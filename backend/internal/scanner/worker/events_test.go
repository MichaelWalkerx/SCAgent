package worker

import (
	"sync"
	"testing"
	"time"
)

func TestEventBusSubscribePublishAndUnsubscribe(t *testing.T) {
	bus := NewEventBus()
	events, cancel := bus.Subscribe(42)
	bus.Publish(42, Event{Status: "PARSING", Progress: 30, Message: "解析中"})
	select {
	case event := <-events:
		if event.Status != "PARSING" || event.CreatedAt.IsZero() {
			t.Fatalf("unexpected event: %#v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("event was not delivered")
	}
	bus.Publish(41, Event{Message: "other task"})
	cancel()
	cancel()
	if _, open := <-events; open {
		t.Fatal("subscription should be closed exactly once")
	}
}

func TestEventBusDoesNotBlockSlowConsumers(t *testing.T) {
	bus := NewEventBus()
	_, cancel := bus.Subscribe(1)
	defer cancel()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 200; i++ {
			bus.Publish(1, Event{Progress: i})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("publisher was blocked by a slow client")
	}
}

func TestEventBusSupportsMultipleConsumers(t *testing.T) {
	bus := NewEventBus()
	first, cancelFirst := bus.Subscribe(1)
	second, cancelSecond := bus.Subscribe(1)
	defer cancelFirst()
	defer cancelSecond()
	bus.Publish(1, Event{Status: "COMPLETED"})
	var group sync.WaitGroup
	group.Add(2)
	for _, channel := range []<-chan Event{first, second} {
		go func() {
			defer group.Done()
			if event := <-channel; event.Status != "COMPLETED" {
				t.Error("wrong completion event")
			}
		}()
	}
	group.Wait()
}
