package service

import (
	"context"
	"errors"
	"os"

	"gorm.io/gorm"
	"scagent/backend/internal/model"
	"scagent/backend/internal/scanner/source"
)

func MaterializeWorkspace(ctx context.Context, db *gorm.DB, git *GitClient, task *model.ScanTask, workRoot string) (string, func(), error) {
	if err := os.MkdirAll(workRoot, 0o750); err != nil {
		return "", nil, err
	}
	directory, err := os.MkdirTemp(workRoot, "ai-analysis-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(directory) }
	switch task.SourceType {
	case "UPLOAD":
		if err := verifyUpload(task.UploadFilePath, task.UploadFileSHA256); err != nil {
			cleanup()
			return "", nil, err
		}
		if err := source.ExtractArchive(ctx, task.UploadFilePath, directory); err != nil {
			cleanup()
			return "", nil, err
		}
	case "GIT":
		var config *model.GitConfig
		if task.GitConfigID != nil {
			var stored model.GitConfig
			if err := db.WithContext(ctx).First(&stored, *task.GitConfigID).Error; err != nil {
				cleanup()
				return "", nil, err
			}
			config = &stored
		}
		if _, err := git.CloneRevision(ctx, task.GitURL, task.GitBranch, task.GitCommitSHA, directory, config); err != nil {
			cleanup()
			return "", nil, err
		}
	default:
		cleanup()
		return "", nil, errors.New("unsupported source type")
	}
	return directory, cleanup, nil
}
