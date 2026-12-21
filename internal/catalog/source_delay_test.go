package catalog

import "testing"

func TestSourceRefreshAndRetryDelaysStayBounded(t *testing.T) {
	const now int64 = 10000
	for _, id := range []string{"alpha", "beta", "gamma"} {
		source := Source{ID: id, RefreshSeconds: 600, ValidUntil: now + 3600}
		due := nextSourceSync(source, now)
		if due < now+600 || due > now+660 || nextSourceSync(source, now) != due {
			t.Fatal("unstable refresh offset or provider minimum not respected")
		}
		source.ValidUntil = now + 10
		if nextSourceSync(source, now) != source.ValidUntil {
			t.Fatal("refresh exceeds source validity")
		}
		job := Job{ID: id}
		for i, base := range []int64{5, 10, 20, 40, 80, 160, 320, 640} {
			job.Attempts = i + 1
			got := jobRetryDelay(job)
			if got < base || got > base+base/5 || jobRetryDelay(job) != got {
				t.Fatal("retry outside exponential interval or unstable across restarts", job.Attempts)
			}
		}
	}
}
