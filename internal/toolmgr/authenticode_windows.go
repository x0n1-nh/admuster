package toolmgr

import (
	"fmt"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/x0n1-nh/admuster/internal/protection"
)

// sigLimit is the time limit of one signature check: a backstop, since the
// check fetches nothing from the network and answers in well under a second.
var sigLimit = 20 * time.Second

// trustCall makes one call of WinVerifyTrust (tests replace it).
var trustCall = winVerifyTrust

// VerifyAuthenticode reports the Authenticode signature status of a Windows
// executable — the AUTHENTICITY check, distinct from the SHA-256 INTEGRITY
// check. Integrity answers "did I receive the bytes the server sent" (and, when
// pinned, "are they the expected bytes"); authenticity answers "who signed
// these bytes". Many AD tools are unsigned, so
// a NotSigned result is informational, not a failure — it is recorded so the
// operator can make a policy decision.
//
// Returns (status, signer). status is one of PowerShell's SignatureStatus
// values (Valid, NotSigned, HashMismatch, NotTrusted, NotSupportedFileFormat,
// Incompatible, UnknownError), or "Unavailable" if the check could not run.
// signer is the signing certificate subject when present. Only the embedded
// signature is read: a file signed only through a Windows catalog reads
// NotSigned.
func VerifyAuthenticode(path string) (status string, signer string) {
	status, signer, _ = CheckAuthenticode(path)
	return status, signer
}

// CheckAuthenticode is VerifyAuthenticode plus a note: for a verdict that rests
// on the certificate chain, that the check was made offline and whether
// revocation was checked; without a verdict, why, how long the check took
// against its limit, and the session it ran in. Empty for an unsigned file.
func CheckAuthenticode(path string) (status, signer, note string) {
	call := trustCall
	r := runWithin(sigLimit, func() trustRun {
		return verifyOffline(func(s trustSetting) (trustAnswer, error) { return call(path, s) })
	})
	r.Console, r.Session = protection.StdinIsConsole(), sessionID()
	return trustOutcome(r)
}

// WINTRUST_ACTION_GENERIC_VERIFY_V2: the Authenticode policy.
var actionGenericVerifyV2 = syscall.GUID{Data1: 0x00aac56b, Data2: 0xcd44, Data3: 0x11d0,
	Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee}}

const (
	wtdUINone            = 2
	wtdChoiceFile        = 1
	wtdStateActionVerify = 1
	wtdStateActionClose  = 2

	certNameRDNType        = 2
	certX500NameStr        = 3
	certNameStrReverseFlag = 0x02000000

	loadLibrarySearchSystem32 = 0x00000800
)

// wintrustFileInfo is WINTRUST_FILE_INFO.
type wintrustFileInfo struct {
	Size         uint32
	FilePath     *uint16
	File         syscall.Handle
	KnownSubject *syscall.GUID
}

// wintrustData is WINTRUST_DATA.
type wintrustData struct {
	Size               uint32
	PolicyCallbackData uintptr
	SIPClientData      uintptr
	UIChoice           uint32
	RevocationChecks   uint32
	UnionChoice        uint32
	FileInfo           *wintrustFileInfo
	StateAction        uint32
	StateData          syscall.Handle
	URLReference       *uint16
	ProvFlags          uint32
	UIContext          uint32
	SignatureSettings  uintptr
}

// cryptProviderSgnr is CRYPT_PROVIDER_SGNR, as far as the check reads it.
type cryptProviderSgnr struct {
	Size               uint32
	VerifyAsOf         syscall.Filetime
	CertChainCount     uint32
	CertChain          *cryptProviderCert
	SignerType         uint32
	Signer             uintptr
	Error              uint32
	CounterSignerCount uint32
	CounterSigners     uintptr
	ChainContext       *syscall.CertChainContext
}

// cryptProviderCert is the start of CRYPT_PROVIDER_CERT.
type cryptProviderCert struct {
	Size uint32
	Cert *syscall.CertContext
}

var (
	trustOnce  sync.Once
	trustErr   error
	trustPaths map[string]string
	trustProcs struct{ verify, provData, signer, nameString uintptr }
)

// loadTrust loads wintrust.dll and crypt32.dll from the system folder only, so
// a library of the same name next to the program, or in its working folder,
// is never used.
func loadTrust() error {
	trustOnce.Do(func() {
		kernel32 := syscall.NewLazyDLL("kernel32.dll")
		loadEx := kernel32.NewProc("LoadLibraryExW")
		fileName := kernel32.NewProc("GetModuleFileNameW")
		trustPaths = map[string]string{}
		load := func(name string) syscall.Handle {
			if trustErr != nil {
				return 0
			}
			p, _ := syscall.UTF16PtrFromString(name)
			h, _, err := loadEx.Call(uintptr(unsafe.Pointer(p)), 0, loadLibrarySearchSystem32)
			if h == 0 {
				trustErr = fmt.Errorf("%s: %v", name, err)
				return 0
			}
			buf := make([]uint16, 1024)
			if n, _, _ := fileName.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); n > 0 {
				trustPaths[name] = syscall.UTF16ToString(buf[:n])
			}
			return syscall.Handle(h)
		}
		find := func(h syscall.Handle, name string) uintptr {
			if trustErr != nil {
				return 0
			}
			p, err := syscall.GetProcAddress(h, name)
			if err != nil {
				trustErr = fmt.Errorf("%s: %v", name, err)
			}
			return p
		}
		wintrust, crypt32 := load("wintrust.dll"), load("crypt32.dll")
		trustProcs.verify = find(wintrust, "WinVerifyTrust")
		trustProcs.provData = find(wintrust, "WTHelperProvDataFromStateData")
		trustProcs.signer = find(wintrust, "WTHelperGetProvSignerFromChain")
		trustProcs.nameString = find(crypt32, "CertGetNameStringW")
	})
	return trustErr
}

// trustLibPaths are the files the libraries were loaded from.
func trustLibPaths() map[string]string { return trustPaths }

// winVerifyTrust asks WinVerifyTrust about the embedded signature of path,
// without any window, with the revocation and provider flags of s. It reads the
// signer and the state of its certificate chain before releasing Windows' data.
func winVerifyTrust(path string, s trustSetting) (trustAnswer, error) {
	if err := loadTrust(); err != nil {
		return trustAnswer{}, err
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return trustAnswer{}, err
	}
	// Windows keeps pointers to file and data from the call that verifies to the
	// call that releases. Pinned, they live on the heap and never move; on a
	// goroutine's stack they could be moved in between.
	var pin runtime.Pinner
	defer pin.Unpin()
	file := &wintrustFileInfo{FilePath: name}
	pin.Pin(file)
	file.Size = uint32(unsafe.Sizeof(*file))
	data := &wintrustData{
		UIChoice:         wtdUINone,
		RevocationChecks: s.RevocationChecks,
		UnionChoice:      wtdChoiceFile,
		FileInfo:         file,
		StateAction:      wtdStateActionVerify,
		ProvFlags:        s.ProvFlags,
	}
	pin.Pin(data)
	data.Size = uint32(unsafe.Sizeof(*data))
	noWindow := uintptr(syscall.InvalidHandle)
	ret, _, _ := syscall.SyscallN(trustProcs.verify, noWindow,
		uintptr(unsafe.Pointer(&actionGenericVerifyV2)), uintptr(unsafe.Pointer(data)))
	a := trustAnswer{Code: uint32(ret)}
	if data.StateData != 0 {
		readSigner(data.StateData, &a)
		data.StateAction = wtdStateActionClose
		syscall.SyscallN(trustProcs.verify, noWindow,
			uintptr(unsafe.Pointer(&actionGenericVerifyV2)), uintptr(unsafe.Pointer(data)))
	}
	runtime.KeepAlive(name)
	return a, nil
}

// readSigner fills the signer's subject and the state of its chain from
// Windows' data of a verification.
func readSigner(state syscall.Handle, a *trustAnswer) {
	prov, _, _ := syscall.SyscallN(trustProcs.provData, uintptr(state))
	if prov == 0 {
		return
	}
	at, _, _ := syscall.SyscallN(trustProcs.signer, prov, 0, 0, 0)
	if at == 0 {
		return
	}
	sg := (*cryptProviderSgnr)(windowsMemory(at))
	if sg.Size < uint32(unsafe.Sizeof(*sg)) {
		return
	}
	if sg.ChainContext != nil {
		a.HaveChain, a.ChainErrors = true, sg.ChainContext.TrustStatus.ErrorStatus
		a.RevocationChecked = revocationRecorded(sg.ChainContext)
	}
	if sg.CertChainCount > 0 && sg.CertChain != nil && sg.CertChain.Cert != nil {
		a.Signer = subjectName(sg.CertChain.Cert)
	}
}

// revocationRecorded: in the signer's chain, every certificate below the root
// carries a revocation result, and each result is "not revoked". Only that is
// evidence that revocation was checked.
func revocationRecorded(cc *syscall.CertChainContext) bool {
	if cc.ChainCount == 0 || cc.Chains == nil {
		return false
	}
	chain := *cc.Chains
	if chain == nil || chain.NumElements < 2 || chain.Elements == nil {
		return false
	}
	elems := unsafe.Slice(chain.Elements, chain.NumElements)
	for _, e := range elems[:len(elems)-1] {
		if e == nil || e.RevocationInfo == nil || e.RevocationInfo.RevocationResult != 0 {
			return false
		}
	}
	return true
}

// windowsMemory is an address Windows returned, as a pointer. The memory
// belongs to Windows, not to Go, and stays valid until the verification's data
// is released.
func windowsMemory(at uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&at))
}

// subjectName is the certificate's subject written as .NET writes
// X509Certificate.Subject (what Get-AuthenticodeSignature shows).
func subjectName(cert *syscall.CertContext) string {
	strType := uint32(certX500NameStr | certNameStrReverseFlag)
	n, _, _ := syscall.SyscallN(trustProcs.nameString, uintptr(unsafe.Pointer(cert)), certNameRDNType, 0,
		uintptr(unsafe.Pointer(&strType)), 0, 0)
	if n <= 1 {
		return ""
	}
	buf := make([]uint16, n)
	n, _, _ = syscall.SyscallN(trustProcs.nameString, uintptr(unsafe.Pointer(cert)), certNameRDNType, 0,
		uintptr(unsafe.Pointer(&strType)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n <= 1 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

// sessionID is the Windows session of this process: 0 is the session of
// services and of tasks that run without a logged-on desktop.
func sessionID() string {
	var id uint32
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("ProcessIdToSessionId")
	if ok, _, _ := proc.Call(uintptr(syscall.Getpid()), uintptr(unsafe.Pointer(&id))); ok == 0 {
		return ""
	}
	s := strconv.FormatUint(uint64(id), 10)
	if id == 0 {
		s += " (no desktop)"
	}
	return s
}
