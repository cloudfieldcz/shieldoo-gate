package component

// SetInventoryChunkForTest overrides the per-transaction row budget of
// ReplaceComponentPackages and installs a hook that runs after each committed
// chunk transaction.
func SetInventoryChunkForTest(s *Store, rows int, afterChunk func()) {
	s.inventoryChunk = rows
	s.afterInventoryChunk = afterChunk
}
