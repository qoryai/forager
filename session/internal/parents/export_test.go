package parents

// KnownCalls is the number of tool calls the mapper keeps.
func KnownCalls(m *Mapper) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.calls)
}
