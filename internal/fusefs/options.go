package fusefs

// MountOptions configures mounting of an encrypted FUSE workspace.
type MountOptions struct {
	Foreground bool
	Debug      bool
	AllowOther bool
	ReadyFD    int
}
