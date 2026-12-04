package matcher

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"

	"scagent/backend/internal/model"
)

func componentBatchDigest(components []model.TaskComponent) string {
	purls := make([]string, 0, len(components))
	for _, component := range components {
		purls = append(purls, component.PURL)
	}
	sort.Strings(purls)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(purls, "\x00"))))
}
