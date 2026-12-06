package worker

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"time"

	"gorm.io/gorm"
	"scagent/backend/internal/model"
)

var ErrTaskNotStartable = errors.New("task is already queued or running")
var ErrTaskNotCancellable = errors.New("task is not queued or running")

type Executor interface {
	Execute(ctx context.Context, task *model.ScanTask, workDir string, report Reporter) error
}

type Reporter func(status string, progress int, stage, level, message string)

type job struct {
	taskID int64
	ctx    context.Context
}

type CompletionNotifier interface {
	ScanCompleted(context.Context, int64)
}

type Pool struct {
	db       *gorm.DB
	events   *EventBus
	executor Executor
	notifier CompletionNotifier
	workRoot string
	jobs     chan job
	cancels  sync.Map
	wg       sync.WaitGroup
	timeout  time.Duration
}

func NewPool(db *gorm.DB, events *EventBus, executor Executor, concurrency int, workRoot string) *Pool {
	if concurrency < 1 {
		concurrency = 1
	}
	return &Pool{db: db, events: events, executor: executor, workRoot: workRoot, jobs: make(chan job, 1024), timeout: 15 * time.Minute}
}

func (p *Pool) SetNotifier(notifier CompletionNotifier) { p.notifier = notifier }

func (p *Pool) Start(ctx context.Context, concurrency int) {
	if concurrency < 1 {
		concurrency = 1
	}
	for i := 0; i < concurrency; i++ {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case queued := <-p.jobs:
					p.run(ctx, queued)
				}
			}
		}()
	}
}

func (p *Pool) Shutdown() { p.wg.Wait() }

func (p *Pool) Recover(ctx context.Context) error {
	return p.db.WithContext(ctx).Model(&model.ScanTask{}).Where("status IN ?", []string{"QUEUED", "CLONING", "EXTRACTING", "PARSING", "MATCHING", "AI_ANALYZING"}).Updates(map[string]interface{}{"status": "FAILED", "error_message": "服务重启导致扫描中断，请重新启动任务", "finished_at": time.Now().UTC()}).Error
}

func (p *Pool) Enqueue(ctx context.Context, taskID int64) error {
	result := p.db.WithContext(ctx).Model(&model.ScanTask{}).Where("id = ? AND status IN ?", taskID, []string{"PENDING", "FAILED", "COMPLETED", "CANCELLED"}).Updates(map[string]interface{}{"status": "QUEUED", "progress": 0, "error_message": "", "started_at": nil, "finished_at": nil})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return ErrTaskNotStartable
	}
	queueCtx, cancel := context.WithCancel(context.Background())
	p.cancels.Store(taskID, cancel)
	select {
	case p.jobs <- job{taskID: taskID, ctx: queueCtx}:
		p.publish(taskID, Event{Status: "QUEUED", Stage: "QUEUE", Level: "INFO", Message: "任务已进入扫描队列"})
		return nil
	case <-queueCtx.Done():
		return queueCtx.Err()
	default:
		p.cancels.Delete(taskID)
		cancel()
		_ = p.db.Model(&model.ScanTask{}).Where("id = ? AND status = 'QUEUED'", taskID).Updates(map[string]interface{}{"status": "FAILED", "error_message": "扫描队列已满，请稍后重试"}).Error
		return errors.New("scan queue is full")
	}
}

func (p *Pool) Cancel(ctx context.Context, taskID int64) error {
	result := p.db.WithContext(ctx).Model(&model.ScanTask{}).Where("id = ? AND status IN ?", taskID, []string{"QUEUED", "CLONING", "EXTRACTING", "PARSING", "MATCHING", "AI_ANALYZING"}).Updates(map[string]interface{}{"status": "CANCELLED", "error_message": "任务已取消", "finished_at": time.Now().UTC()})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return ErrTaskNotCancellable
	}
	if value, found := p.cancels.Load(taskID); found {
		value.(context.CancelFunc)()
	}
	p.publish(taskID, Event{Status: "CANCELLED", Stage: "CANCEL", Level: "WARN", Message: "任务已由用户取消"})
	return nil
}

func (p *Pool) run(parent context.Context, queued job) {
	value, found := p.cancels.Load(queued.taskID)
	if !found {
		return
	}
	defer func() {
		value.(context.CancelFunc)()
		p.cancels.Delete(queued.taskID)
	}()
	var task model.ScanTask
	if err := p.db.First(&task, queued.taskID).Error; err != nil || task.Status != "QUEUED" {
		return
	}
	ctx, cancel := context.WithCancel(queued.ctx)
	stopParent := context.AfterFunc(parent, cancel)
	defer stopParent()
	defer cancel()
	timeoutCtx, timeout := context.WithTimeout(ctx, p.timeout)
	defer timeout()
	if err := os.MkdirAll(p.workRoot, 0o750); err != nil {
		p.fail(queued.taskID, "INGEST", "无法创建扫描工作目录", err)
		return
	}
	workDir, err := os.MkdirTemp(p.workRoot, "task-"+strconv.FormatInt(queued.taskID, 10)+"-")
	if err != nil {
		p.fail(queued.taskID, "INGEST", "无法创建扫描工作目录", err)
		return
	}
	defer func() {
		if err := os.RemoveAll(workDir); err != nil {
			slog.Warn("clean scan workspace", "task_id", queued.taskID, "error", err)
		}
	}()
	now := time.Now().UTC()
	if err := p.db.Model(&task).Updates(map[string]interface{}{"started_at": now, "finished_at": nil}).Error; err != nil {
		return
	}
	status := "EXTRACTING"
	if task.SourceType == "GIT" {
		status = "CLONING"
	}
	report := func(status string, progress int, stage, level, message string) {
		if timeoutCtx.Err() != nil {
			return
		}
		if level == "" {
			level = "INFO"
		}
		updates := map[string]interface{}{"status": status, "progress": progress}
		if err := p.db.Model(&model.ScanTask{}).Where("id = ? AND status NOT IN ?", queued.taskID, []string{"CANCELLED", "FAILED", "COMPLETED"}).Updates(updates).Error; err != nil {
			slog.Error("update scan progress", "task_id", queued.taskID, "error", err)
		}
		p.publish(queued.taskID, Event{Status: status, Progress: progress, Stage: stage, Level: level, Message: message})
	}
	report(status, 5, "INGEST", "INFO", "开始获取扫描源码")
	err = p.executor.Execute(timeoutCtx, &task, workDir, report)
	if timeoutCtx.Err() != nil {
		message := "任务已取消"
		if errors.Is(timeoutCtx.Err(), context.DeadlineExceeded) {
			message = "扫描已超过 15 分钟时限"
		}
		p.db.Model(&model.ScanTask{}).Where("id = ?", queued.taskID).Updates(map[string]interface{}{"status": "CANCELLED", "error_message": message, "finished_at": time.Now().UTC()})
		p.publish(queued.taskID, Event{Status: "CANCELLED", Stage: "CANCEL", Level: "WARN", Message: message})
		return
	}
	if err != nil {
		p.fail(queued.taskID, "SCAN", "扫描失败", err)
		return
	}
	var completed model.ScanTask
	if err := p.db.First(&completed, queued.taskID).Error; err != nil {
		return
	}
	now = time.Now().UTC()
	p.db.Model(&completed).Updates(map[string]interface{}{"status": "COMPLETED", "progress": 100, "finished_at": now, "error_message": ""})
	p.publish(queued.taskID, Event{Status: "COMPLETED", Progress: 100, Stage: "COMPLETE", Level: "INFO", Message: "扫描完成", Data: map[string]interface{}{"vuln_total": completed.VulnTotal, "vuln_critical": completed.VulnCritical, "vuln_high": completed.VulnHigh, "vuln_medium": completed.VulnMedium, "vuln_low": completed.VulnLow, "component_count": completed.ComponentCount}})
	if p.notifier != nil {
		go p.notifier.ScanCompleted(context.Background(), queued.taskID)
	}
}

func (p *Pool) fail(taskID int64, stage, message string, err error) {
	slog.Error("scan task failed", "task_id", taskID, "stage", stage, "error", err)
	result := p.db.Model(&model.ScanTask{}).Where("id = ? AND status <> 'CANCELLED'", taskID).Updates(map[string]interface{}{"status": "FAILED", "error_message": message + ": " + err.Error(), "finished_at": time.Now().UTC()})
	if result.RowsAffected > 0 {
		p.publish(taskID, Event{Status: "FAILED", Stage: stage, Level: "ERROR", Message: message + ": " + err.Error()})
	}
}

func (p *Pool) publish(taskID int64, event Event) {
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	if event.Level == "" {
		event.Level = "INFO"
	}
	if event.Stage != "QUEUE" || event.Status != "QUEUED" {
		entry := model.ScanTaskLog{TaskID: taskID, Level: event.Level, Stage: event.Stage, Message: event.Message, CreatedAt: event.CreatedAt}
		if err := p.db.Create(&entry).Error; err != nil {
			slog.Error("persist scan log", "task_id", taskID, "error", err)
		}
	}
	p.events.Publish(taskID, event)
}
