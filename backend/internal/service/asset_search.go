package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/semver"
	"gorm.io/gorm"
	"scagent/backend/internal/middleware"
	"scagent/backend/internal/repository"
)

var ErrInvalidVersionRange = errors.New("invalid component version range")

type AssetSearchParams struct {
	Keyword       string
	Ecosystem     string
	VersionPrefix string
	VersionRange  string
	DeptID        int64
	LatestOnly    bool
	Page          int
	PageSize      int
}

type AssetComponentRow struct {
	ComponentID        int64     `json:"component_id" gorm:"column:component_id"`
	TaskID             int64     `json:"task_id" gorm:"column:task_id"`
	TaskNo             string    `json:"task_no" gorm:"column:task_no"`
	TaskName           string    `json:"task_name" gorm:"column:task_name"`
	DeptID             int64     `json:"dept_id" gorm:"column:dept_id"`
	DepartmentName     string    `json:"department_name" gorm:"column:department_name"`
	CreatorName        string    `json:"creator_name" gorm:"column:creator_name"`
	LastScannedAt      time.Time `json:"last_scanned_at" gorm:"column:last_scanned_at"`
	Ecosystem          string    `json:"ecosystem" gorm:"column:ecosystem"`
	ComponentName      string    `json:"component_name" gorm:"column:component_name"`
	Version            string    `json:"version" gorm:"column:version"`
	PURL               string    `json:"purl" gorm:"column:purl"`
	License            string    `json:"license" gorm:"column:license"`
	LicenseRisk        string    `json:"license_risk" gorm:"column:license_risk"`
	IsDirect           bool      `json:"is_direct" gorm:"column:is_direct"`
	DependencyDepth    int16     `json:"dependency_depth" gorm:"column:dependency_depth"`
	ManifestPath       string    `json:"manifest_path" gorm:"column:manifest_path"`
	VulnerabilityCount int64     `json:"vulnerability_count" gorm:"column:vulnerability_count"`
}

type AssetVersionCount struct {
	Version string `json:"version"`
	Count   int    `json:"count"`
}

type AssetSearchStats struct {
	AffectedTasks int                 `json:"affected_tasks"`
	Departments   int                 `json:"departments"`
	Versions      []AssetVersionCount `json:"versions"`
}

type AssetSearchResult struct {
	Items    []AssetComponentRow `json:"items"`
	Total    int64               `json:"total"`
	Page     int                 `json:"page"`
	PageSize int                 `json:"page_size"`
	Stats    AssetSearchStats    `json:"stats"`
}

type AssetSearchService struct {
	db *gorm.DB
}

func NewAssetSearchService(db *gorm.DB) *AssetSearchService {
	return &AssetSearchService{db: db}
}

func (s *AssetSearchService) Search(ctx context.Context, principal *middleware.Principal, params AssetSearchParams) (*AssetSearchResult, error) {
	rows, stats, err := s.Find(ctx, principal, params)
	if err != nil {
		return nil, err
	}
	page, pageSize := params.Page, params.PageSize
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	start := (page - 1) * pageSize
	if start > len(rows) {
		start = len(rows)
	}
	end := start + pageSize
	if end > len(rows) {
		end = len(rows)
	}
	items := append([]AssetComponentRow(nil), rows[start:end]...)
	if items == nil {
		items = []AssetComponentRow{}
	}
	return &AssetSearchResult{Items: items, Total: int64(len(rows)), Page: page, PageSize: pageSize, Stats: stats}, nil
}

func (s *AssetSearchService) Find(ctx context.Context, principal *middleware.Principal, params AssetSearchParams) ([]AssetComponentRow, AssetSearchStats, error) {
	constraints, err := parseVersionConstraints(params.VersionRange)
	if err != nil {
		return nil, AssetSearchStats{}, err
	}
	query := s.db.WithContext(ctx).Table("task_components").
		Joins("JOIN scan_tasks ON scan_tasks.id = task_components.task_id AND scan_tasks.deleted_at IS NULL").
		Joins("JOIN departments ON departments.id = scan_tasks.dept_id").
		Joins("JOIN users ON users.id = scan_tasks.created_by").
		Where("scan_tasks.status = ?", "COMPLETED")
	query = repository.ApplyDataScope(query, principal, "scan_tasks.dept_id", "scan_tasks.created_by")
	if params.LatestOnly {
		latest := s.db.WithContext(ctx).Table("scan_tasks").Select("DISTINCT ON (dept_id, name) id").Where("deleted_at IS NULL AND status = 'COMPLETED'").Order("dept_id, name, finished_at DESC NULLS LAST, id DESC")
		query = query.Where("scan_tasks.id IN (?)", latest)
	}
	if params.DeptID > 0 {
		query = query.Where("scan_tasks.dept_id = ?", params.DeptID)
	}
	if ecosystem := strings.TrimSpace(params.Ecosystem); ecosystem != "" {
		query = query.Where("task_components.ecosystem = ?", strings.ToLower(ecosystem))
	}
	if prefix := strings.TrimSpace(params.VersionPrefix); prefix != "" {
		query = query.Where("task_components.version LIKE ?", prefix+"%")
	}
	if keyword := strings.TrimSpace(params.Keyword); keyword != "" {
		if strings.HasPrefix(strings.ToLower(keyword), "pkg:") {
			query = query.Where("task_components.purl = ?", keyword)
		} else {
			query = query.Where("task_components.name ILIKE ? OR task_components.purl ILIKE ?", "%"+keyword+"%", "%"+keyword+"%")
		}
	}
	rows := make([]AssetComponentRow, 0)
	if err := query.Select(`task_components.id AS component_id, scan_tasks.id AS task_id, scan_tasks.task_no,
		scan_tasks.name AS task_name, scan_tasks.dept_id, departments.name AS department_name,
		users.display_name AS creator_name, scan_tasks.finished_at AS last_scanned_at,
		task_components.ecosystem, task_components.name AS component_name, task_components.version,
		task_components.purl, task_components.license, task_components.license_risk,
		task_components.is_direct, task_components.dependency_depth, task_components.manifest_path,
		(SELECT COUNT(*) FROM task_vulnerabilities WHERE task_vulnerabilities.component_id = task_components.id) AS vulnerability_count`).
		Order("departments.name, scan_tasks.name, task_components.ecosystem, task_components.name, task_components.version, task_components.id").
		Limit(100000).Scan(&rows).Error; err != nil {
		return nil, AssetSearchStats{}, err
	}
	if len(constraints) > 0 {
		filtered := rows[:0]
		for _, row := range rows {
			if matchesVersionConstraints(row.Version, constraints) {
				filtered = append(filtered, row)
			}
		}
		rows = filtered
	}
	return rows, summarizeAssetRows(rows), nil
}

func summarizeAssetRows(rows []AssetComponentRow) AssetSearchStats {
	tasks := map[int64]struct{}{}
	departments := map[int64]struct{}{}
	versions := map[string]int{}
	for _, row := range rows {
		tasks[row.TaskID] = struct{}{}
		departments[row.DeptID] = struct{}{}
		versions[row.Version]++
	}
	stats := AssetSearchStats{AffectedTasks: len(tasks), Departments: len(departments), Versions: make([]AssetVersionCount, 0, len(versions))}
	for version, count := range versions {
		stats.Versions = append(stats.Versions, AssetVersionCount{Version: version, Count: count})
	}
	sort.Slice(stats.Versions, func(i, j int) bool {
		if stats.Versions[i].Count != stats.Versions[j].Count {
			return stats.Versions[i].Count > stats.Versions[j].Count
		}
		return compareAssetVersions(stats.Versions[i].Version, stats.Versions[j].Version) < 0
	})
	return stats
}

type versionConstraint struct {
	operator string
	version  string
}

var constraintPattern = regexp.MustCompile(`^(>=|<=|!=|=|>|<)?\s*(v?[0-9][0-9A-Za-z.+_-]*)$`)

func parseVersionConstraints(expression string) ([]versionConstraint, error) {
	expression = strings.TrimSpace(expression)
	if expression == "" {
		return nil, nil
	}
	parts := strings.Split(expression, ",")
	constraints := make([]versionConstraint, 0, len(parts))
	for _, part := range parts {
		matches := constraintPattern.FindStringSubmatch(strings.TrimSpace(part))
		if len(matches) != 3 {
			return nil, fmt.Errorf("%w: %s", ErrInvalidVersionRange, expression)
		}
		operator := matches[1]
		if operator == "" {
			operator = "="
		}
		constraints = append(constraints, versionConstraint{operator: operator, version: matches[2]})
	}
	return constraints, nil
}

func matchesVersionConstraints(version string, constraints []versionConstraint) bool {
	for _, constraint := range constraints {
		comparison := compareAssetVersions(version, constraint.version)
		matched := map[string]bool{">": comparison > 0, ">=": comparison >= 0, "<": comparison < 0, "<=": comparison <= 0, "=": comparison == 0, "!=": comparison != 0}[constraint.operator]
		if !matched {
			return false
		}
	}
	return true
}

func compareAssetVersions(left, right string) int {
	normalize := func(value string) string {
		value = strings.TrimSpace(value)
		if !strings.HasPrefix(value, "v") {
			value = "v" + value
		}
		return value
	}
	leftNormalized, rightNormalized := normalize(left), normalize(right)
	if semver.IsValid(leftNormalized) && semver.IsValid(rightNormalized) {
		return semver.Compare(leftNormalized, rightNormalized)
	}
	leftParts, rightParts := strings.FieldsFunc(left, func(r rune) bool { return r == '.' || r == '-' || r == '+' }), strings.FieldsFunc(right, func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	for index := 0; index < len(leftParts) || index < len(rightParts); index++ {
		if index >= len(leftParts) {
			return -1
		}
		if index >= len(rightParts) {
			return 1
		}
		leftNumber, leftErr := strconv.Atoi(leftParts[index])
		rightNumber, rightErr := strconv.Atoi(rightParts[index])
		if leftErr == nil && rightErr == nil {
			if leftNumber < rightNumber {
				return -1
			}
			if leftNumber > rightNumber {
				return 1
			}
		} else if comparison := strings.Compare(leftParts[index], rightParts[index]); comparison != 0 {
			return comparison
		}
	}
	return 0
}
