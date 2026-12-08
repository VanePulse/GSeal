//go:build !gsealtest

package keys

// Default returns the key backend for new keys: the best one that works here.
func Default() Backend { return Auto{} }

func readFacts() Facts { return hardwareFacts() }

func detectTest(string) (Backend, bool) { return nil, false }

func byNameTest(string) (Backend, bool) { return nil, false }
