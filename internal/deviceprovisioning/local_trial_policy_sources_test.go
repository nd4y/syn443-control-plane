package deviceprovisioning

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestLocalTrialPolicySourcesRequireAuthenticatedOwner(t *testing.T) {
	db := &sql.DB{}
	reader, err := catalog.NewStore(db, bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	foreign := *reader
	foreign.DB = &sql.DB{}
	id := identity.Hash([]byte("isolated trial scope"))
	auth := &authenticatedTrialAuthority{scope: LocalTrialConfigScope{AdmissionID: id}, store: &enrollment.Store{DB: db}}
	for _, tc := range []struct {
		auth    LocalTrialConfigAuthority
		sources *catalog.Store
	}{
		{auth, nil}, {auth, &catalog.Store{}}, {nil, reader},
		{&localTrialConfigBootstrapAuthority{}, reader},
		{auth, &catalog.Store{DB: db}}, {auth, &foreign}, {auth, reader},
	} {
		if got, err := NewAuthenticatedLocalTrialPolicyAuthority(tc.auth, tc.sources); got != nil || !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("unbound or incomplete CONFIG source owner accepted")
		}
	}
	prepared := localTrialCompilation{plain: []byte(id)}
	raw, err := json.Marshal(prepared)
	if err != nil || string(raw) != "{}" || strings.Contains(fmt.Sprintf("%#v %+v", prepared, prepared), id) {
		t.Fatal("private CONFIG data exposed")
	}
	if _, err := (&localTrialSourceOwner{}).lock(t.Context(), nil, LocalTrialConfigAdmission{}, time.Time{}); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("accepted an uncaptured source")
	}
}
