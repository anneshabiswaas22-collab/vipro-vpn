package meter

import "testing"

func TestMissingReceiptDeniesBeforeNextWrite(t *testing.T) {
	dir, key := setup(t)
	svc := openTest(t, dir)
	l := svc.ledgers[0]
	install(t, l, key)
	v := Sample{Version, 1, epoch, 100, 200, 1, "READY"}
	first, _, err := l.apply("sample", mutation{Reading: &v})
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.db.Delete(l.receiptKey(first.ID), nil); err != nil {
		t.Fatal(err)
	}
	v.Upload++
	v.ObservedAt++
	e, fresh, err := l.apply("sample", mutation{Reading: &v})
	d, _, checkErr := l.check(1)
	_, verifyErr := l.verify()
	t.Logf("reused key, altered reading: accepted=%v old_seq=%d new_seq=%d sameID=%v applyErr=%v checkAllowed=%v checkErr=%v auditErr=%v", fresh, first.Sequence, e.Sequence, e.ID == first.ID, err, d.Allowed, checkErr, verifyErr)
	if err != errStore || fresh || d.Allowed || checkErr != errStore || verifyErr != errStore || l.head.Sequence != first.Sequence {
		t.Error("failed to detect inconsistent receipt before accepting new usage")
	}
}
