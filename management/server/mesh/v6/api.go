// api.go|management/server/mesh/v6/api.go|rev 6.0.0
package v6

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"unicode/utf8"

	mesh "github.com/bitwisexornot/netbranch/shared/mesh"
)

// There are no token or key fields in these projections. Read one consistent
// generation and its resources in the same PostgreSQL statement.
var collections = map[string]string{
	"policies": `SELECT group_name,bidirectional_allow_all FROM netbranch_v6.policy WHERE network=n.id`,
	"peers": `SELECT p.id,p.label,host(p.address) AS address,a.revoked,m.gateway_site,
 d.generation AS applied_generation,d.applied
 FROM netbranch_v6.peer p JOIN netbranch_v6.admission a ON a.id=p.admission
 LEFT JOIN netbranch_v6.machine m ON m.admission=a.id LEFT JOIN netbranch_v6.delivery d ON d.admission=a.id
 WHERE a.network=n.id ORDER BY p.address`,
	"sites": `SELECT m.gateway_site AS site,p.id AS gateway,p.label FROM netbranch_v6.machine m
 JOIN netbranch_v6.admission a ON m.admission=a.id JOIN netbranch_v6.peer p ON p.admission=a.id
 WHERE a.network=n.id AND NOT a.revoked AND m.gateway_site IS NOT NULL ORDER BY m.gateway_site`,
	"routes": `SELECT format('172.16.%s.0/24',m.gateway_site) AS prefix,p.id AS gateway FROM netbranch_v6.machine m
 JOIN netbranch_v6.admission a ON m.admission=a.id JOIN netbranch_v6.peer p ON p.admission=a.id
 WHERE a.network=n.id AND NOT a.revoked AND m.gateway_site IS NOT NULL ORDER BY m.gateway_site`,
	"groups": `SELECT 'All' AS name, p.id AS peer FROM netbranch_v6.peer p JOIN netbranch_v6.admission a ON a.id=p.admission
 WHERE a.network=n.id AND NOT a.revoked UNION SELECT o.draft->'payload'->>'group',p.id
 FROM netbranch_v6.operation o JOIN netbranch_v6.peer p ON p.id::text=o.draft->>'resource_id'
 JOIN netbranch_v6.admission a ON p.admission=a.id WHERE o.network=n.id AND o.draft->>'action'='group.assign' AND NOT a.revoked ORDER BY 1,2`,
	"invitations": `SELECT operation_id,expires_at,cancelled,consumed_by IS NOT NULL AS used
 FROM netbranch_v6.invitation WHERE network=n.id AND operation_id IS NOT NULL ORDER BY expires_at DESC LIMIT 100`,
}

func (c *Coordinator) readAPI(ctx context.Context, r *http.Request, a adminSession) (any, error) {
	if id := r.PathValue("id"); id != "" {
		if !mesh.ValidID(id) {
			return nil, errInput
		}
		var out operationResult
		err := c.db.QueryRowContext(ctx, `SELECT o.id::text,o.generation,CASE WHEN p.operation_id IS NULL THEN 'committed'
 ELSE coalesce(p.disposition,'awaiting_fence') END FROM netbranch_v6.operation o LEFT JOIN netbranch_v6.promotion p ON p.operation_id=o.id
 WHERE o.network=$1 AND o.subject=$2 AND o.id=$3`, c.networkID, a.Subject, id).Scan(&out.ID, &out.Generation, &out.Status)
		out.Revision = out.Generation
		return out, err
	}
	query, ok := collections[r.PathValue("collection")]
	if !ok {
		return nil, sql.ErrNoRows
	}
	var raw json.RawMessage
	err := c.db.QueryRowContext(ctx, `SELECT jsonb_build_object('network_id',n.id,'revision',n.generation,'items',
 coalesce((SELECT jsonb_agg(row_to_json(v)) FROM (`+query+`) v),'[]'::jsonb))
 FROM netbranch_v6.network n WHERE n.enabled AND n.id=$1`, c.networkID).Scan(&raw)
	return raw, err
}

// Require the exact case, spelling, type and cardinality of each JSON
// member. In particular, duplicate payload keys cannot change a confirmed
// operation, even when they differ only in capitalization.
func fields(raw []byte, names map[string]bool) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return nil, errInput
	}
	out := map[string]json.RawMessage{}
	for d.More() {
		k, e := d.Token()
		key, ok := k.(string)
		if e != nil || !ok || !names[key] || out[key] != nil {
			return nil, errInput
		}
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(v, []byte("null")) {
			return nil, errInput
		}
		out[key] = v
	}
	if end, e := d.Token(); e != nil || end != json.Delim('}') {
		return nil, errInput
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, errInput
	}
	return out, nil
}

func parseOperation(raw []byte, network string) (operation, error) {
	var o operation
	if len(raw) > 4096 || !utf8.Valid(raw) {
		return o, errInput
	}
	values, err := fields(raw, map[string]bool{"operation_id": true, "action": true, "resource_id": true, "expected_revision": true, "payload": true})
	if err != nil || len(values) != 5 {
		return o, errInput
	}
	p, err := fields(values["payload"], map[string]bool{"allow_all": true, "site": true, "group": true})
	if err != nil || json.Unmarshal(raw, &o) != nil || !o.valid(network) || (p["group"] != nil && o.Payload.Group == "") {
		return operation{}, errInput
	}
	return o, nil
}

func (c *Coordinator) api(ctx context.Context, w http.ResponseWriter, r *http.Request, admin string) {
	w.Header().Set("Content-Type", "application/json")
	reply := func(code int, value any) { w.WriteHeader(code); _ = json.NewEncoder(w).Encode(value) }
	fail := func(err error) {
		code := 503
		switch {
		case errors.Is(err, ErrDenied):
			code = 403
		case errors.Is(err, ErrConflict):
			code = 409
		case errors.Is(err, errInput):
			code = 422
		case errors.Is(err, sql.ErrNoRows):
			code = 404
		}
		reply(code, map[string]string{"error": http.StatusText(code)})
	}
	write := r.Method == http.MethodPost
	if admin == "" {
		reply(401, map[string]string{"error": "sign in required"})
		return
	}
	var o operation
	if write {
		typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || typ != "application/json" || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != c.binding.Origin ||
			len(r.Header.Values("X-CSRF-Token")) != 1 || subtle.ConstantTimeCompare([]byte(csrf(admin, "admin")), []byte(r.Header.Get("X-CSRF-Token"))) != 1 {
			fail(ErrDenied)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			fail(errInput)
			return
		}
		o, err = parseOperation(data, c.networkID)
		if err != nil {
			fail(err)
			return
		}
	}
	a, err := c.inspectAdmin(ctx, admin, write, write)
	if err != nil {
		if errors.Is(err, ErrDenied) && a.Subject == "" {
			reply(401, map[string]string{"error": "sign in required"})
			return
		}
		fail(err)
		return
	}
	if !write {
		data, err := c.readAPI(ctx, r, a)
		if err != nil {
			fail(err)
			return
		}
		reply(200, data)
		return
	}
	if o.sensitive() && !a.recent() {
		next, err := c.startStepUp(ctx, w, a, o)
		if err != nil {
			fail(err)
			return
		}
		reply(202, map[string]string{"operation_id": o.ID, "status": "reauthenticate", "authorize": next})
		return
	}
	result, err := c.applyOperation(ctx, a, o, nil)
	if err != nil {
		fail(err)
		return
	}
	if o.Action == "invitation.create" {
		w.Header().Set("Location", "/result/"+o.ID)
	}
	reply(200, result)
}
