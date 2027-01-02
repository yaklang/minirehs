package ragel

import "testing"

func TestEnvelopeSubscription(t *testing.T) {
	roll, err := CompileRollup(testRollupSpec(8))
	if err != nil {
		t.Fatal(err)
	}
	spec := MachineSpec{Start: "size", States: States{
		"size":   {On("0123456789", "", Digit(10)), On(":", "row", BeginEnvelope(), Bound()), Otherwise("broken", Report(Invalid))},
		"row":    {On(";", "", Flush()), Otherwise("", Take(2)), AtEnd(Flush())},
		"broken": {Otherwise(""), AtEnd()},
	}}
	if _, err := CompileMachine(spec); err == nil {
		t.Fatal("unbound aggregate accepted")
	}
	spec.Envelope = &EnvelopeSpec{Role: 1, Rollup: roll}
	p, err := CompileMachine(spec)
	if err != nil {
		t.Fatal(err)
	}
	var c MachineCursor
	var parent MachineField
	count := 0
	sink := func(x MachineField) { parent = x; count++ }
	msg := []byte("5:ab;cd")
	check := func(subscribed bool) {
		count = 0
		if err := c.Reset(p, 11, nil); err != nil {
			t.Fatal(err)
		}
		if subscribed && c.ObserveEnvelope(sink) != nil {
			t.Fatal("declared subscription refused")
		}
		for i := range msg {
			if n, err := c.Feed(msg[i:i+1], false); n != 1 || err != nil {
				t.Fatal(n, err)
			}
		}
		a := c.Stats()
		if !c.Done() || c.Status() != 0 || a.Fields != 2 || a.RawBytes != 4 || a.Consumed != 7 || c.ObserveEnvelope(sink) == nil {
			t.Fatal(a)
		}
		if !subscribed {
			if a.EnvelopeBytes != 0 || a.EnvelopeFields != 0 || count != 0 {
				t.Fatal("inactive observer ran")
			}
			return
		}
		if count != 1 || a.EnvelopeBytes != 5 || a.EnvelopeFields != 1 || parent.RawStart != 13 || parent.RawEnd != 18 || parent.Raw.Bytes != 5 || parent.Role != 1 || !parent.Raw.ContainsByte(';') || !parent.Raw.HasTerminal || !parent.Raw.Terminal.Rollup.Complete {
			t.Fatal("incomplete aggregate")
		}
	}
	check(true)
	check(false)
	if got := testing.AllocsPerRun(20, func() { check(true) }); got != 0 {
		t.Fatal(got)
	}
	if c.Reset(p, 0, nil) != nil || c.ObserveEnvelope(sink) != nil {
		t.Fatal("reset")
	}
	_, err = c.Feed([]byte("5:ab;"), true)
	if err != nil || parent.Status&Partial == 0 || parent.Raw.Bytes != 3 || c.Status()&Partial == 0 {
		t.Fatal("lost interruption")
	}
}
