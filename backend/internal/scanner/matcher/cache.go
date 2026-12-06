package matcher

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"

	"scagent/backend/internal/model"
)

func componentBatchDigest(components []model.TaskComponent) string {
	keys := make([]string, 0, len(components))
	for _, component := range components {
		keys = append(keys, componentMatchKey(component))
	}
	sort.Strings(keys)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(keys, "\x00"))))
}
