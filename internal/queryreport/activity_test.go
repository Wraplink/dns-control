package queryreport

import (
	"testing"
	"time"
)

func TestActivityBatches(t *testing.T) {
	a := new(Activity)
	at := time.Unix(100, 0)
	for i := 1; i <= 251; i++ {
		id := time.Unix(int64(i), 0).String()
		a.Observe(id, at)
		a.Observe(id, at.Add(-time.Minute))
	}
	for _, want := range []int{250, 1, 0} {
		batch := a.take()
		if len(batch) != want {
			t.Fatalf("got %d, want %d", len(batch), want)
		}
		for _, v := range batch {
			if !v.Equal(at) {
				t.Fatal("older report replaced newer activity")
			}
		}
	}
}
