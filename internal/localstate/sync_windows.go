package localstate

// File contents are flushed before replacement. Windows does not support the
// Unix directory fsync operation; os.Rename uses the platform replacement API.
func syncDirectory(string) error {
	return nil
}
