// Package command holds test binary argv subcommand names shared by the test binary and integration tests.
package command

const (
	PreagentParentReadChild          = "preagent-parent-read-child"
	ParentReadChild                  = "parent-read-child"
	Read                             = "read"
	ReadAndBlocked                   = "read-and-blocked"
	WriteToReadonly                  = "write-to-readonly"
	Write                            = "write"
	WriteMustBeDenied                = "write-must-be-denied"
	TruncateMustBeDenied             = "truncate-must-be-denied"
	Truncate                         = "truncate"
	Connect                          = "connect"
	ReadMustBeDenied                 = "read-must-be-denied"
	ParentReadAllowedChildReadDenied = "parent-read-allowed-child-read-denied"
	FilelessExec                     = "fileless-exec"
	FilelessRan                      = "fileless-ran"
	UpdateFD                         = "update-fd"
	GetFDID                          = "get-fd-id"
	List                             = "list"
	Update                           = "update"
	LoadProg                         = "load-prog"
	GetProgFD                        = "get-prog-fd"
	GetMapFD                         = "get-map-fd"
	GetPinnedObject                  = "get-pinned-object"
	GetLinkFD                        = "get-link-fd"
	UpdateLink                       = "update-link"
	DetachLink                       = "detach-link"
	Sleep                            = "sleep"
	PtraceAttach                     = "ptrace-attach"
	PtraceStat                       = "ptrace-stat"
	PtraceMem                        = "ptrace-mem"
	PtraceTraceme                    = "ptrace-traceme"
	PtraceTracemeChild               = "ptrace-traceme-child"
	Tgkill                           = "tgkill"
	MprotectAnon                     = "mprotect-anon"
	MprotectFile                     = "mprotect-file"
	MprotectNoExec                   = "mprotect-noexec"
	ExitBlocked                      = 0
	ExitAccessible                   = 10
	ExitError                        = 2
)
