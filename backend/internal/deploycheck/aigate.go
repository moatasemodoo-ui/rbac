package deploycheck

// --- Global AI concurrency gate ---

type aiGateType struct {
	sem chan struct{}
}

func newAIGate(capacity int) *aiGateType {
	return &aiGateType{sem: make(chan struct{}, capacity)}
}

func (g *aiGateType) tryAcquire() bool {
	select {
	case g.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (g *aiGateType) release() {
	<-g.sem
}

var aiGate = newAIGate(4)
