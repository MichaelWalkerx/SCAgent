package worker

import (
	"sync"
	"time"
)

type Event struct {
	Status    string                 `json:"status,omitempty"`
	Progress  int                    `json:"progress"`
	Stage     string                 `json:"stage,omitempty"`
	Level     string                 `json:"level,omitempty"`
	Message   string                 `json:"message,omitempty"`
	Data      map[string]interface{} `json:"data,omitempty"`
	CreatedAt time.Time              `json:"created_at"`
}

type EventBus struct {
	mu          sync.RWMutex
	nextID      uint64
	subscribers map[int64]map[uint64]chan Event
}

func NewEventBus() *EventBus {
	return &EventBus{subscribers: map[int64]map[uint64]chan Event{}}
}

func (b *EventBus) Subscribe(taskID int64) (<-chan Event, func()) {
	channel := make(chan Event, 64)
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	if b.subscribers[taskID] == nil {
		b.subscribers[taskID] = map[uint64]chan Event{}
	}
	b.subscribers[taskID][id] = channel
	b.mu.Unlock()
	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			b.mu.Lock()
			if subscribers := b.subscribers[taskID]; subscribers != nil {
				if current, found := subscribers[id]; found {
					delete(subscribers, id)
					close(current)
				}
				if len(subscribers) == 0 {
					delete(b.subscribers, taskID)
				}
			}
			b.mu.Unlock()
		})
	}
	return channel, unsubscribe
}

func (b *EventBus) Publish(taskID int64, event Event) {
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, subscriber := range b.subscribers[taskID] {
		select {
		case subscriber <- event:
		default:
			// Slow clients can recover from the persisted task and logs; never block a scan.
		}
	}
}
