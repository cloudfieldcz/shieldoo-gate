package api

import "strconv"

// formatInt64 is a tiny strconv helper used by handlers that compose URLs.
func formatInt64(v int64) string {
	return strconv.FormatInt(v, 10)
}
