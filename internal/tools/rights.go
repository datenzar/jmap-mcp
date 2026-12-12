package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/mikluko/jmap"
	"github.com/mikluko/jmap/mail/email"
	"github.com/mikluko/jmap/mail/mailbox"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
)

func (s *Server) writableMail(ctx context.Context, d *dialog, name string) (*mailContext, *mcp.CallToolResult, error) {
	m, res, err := s.mail(ctx, d, name)
	if err != nil || res != nil {
		return m, res, err
	}
	sess, err := m.c.Session(ctx)
	if err != nil {
		return nil, nil, err
	}
	if sess.Accounts[m.id].IsReadOnly {
		return nil, nil, fmt.Errorf("account %q is read-only", m.name)
	}
	return m, nil, nil
}

func requireRight(mb *mailbox.Mailbox, name string, allow func(*mailbox.Rights) bool) error {
	if mb == nil {
		return fmt.Errorf("cannot verify %s: mailbox is not visible", name)
	}
	if mb.Rights == nil || !allow(mb.Rights) {
		return fmt.Errorf("mailbox %q does not grant %s", mb.Name, name)
	}
	return nil
}

func (m *mailContext) checkFolder(ctx context.Context, parent *mailbox.Mailbox) error {
	if !m.shared {
		return nil
	}
	if parent != nil {
		return requireRight(parent, "mayCreateChild", func(r *mailbox.Rights) bool { return r.MayCreateChild })
	}
	sess, err := m.c.Session(ctx)
	if err != nil {
		return err
	}
	var caps struct{ MayCreateTopLevelMailbox bool }
	if json.Unmarshal(sess.Accounts[m.id].Capabilities[jmapc.CapMail], &caps) != nil || !caps.MayCreateTopLevelMailbox {
		return fmt.Errorf("account %q does not grant mayCreateTopLevelMailbox", m.name)
	}
	return nil
}

// checkEmailRights checks visible memberships. The server still enforces the full ACL.
func (m *mailContext) checkEmailRights(ctx context.Context, ids []string, seen, keywords, remove bool, target *mailbox.Mailbox, list []*mailbox.Mailbox) error {
	if !m.shared {
		return nil
	}
	var err error
	if list == nil {
		list, err = m.mailboxes(ctx)
		if err != nil {
			return err
		}
	}
	boxes := make(map[jmap.ID]*mailbox.Mailbox, len(list))
	for _, mb := range list {
		boxes[mb.ID] = mb
	}
	jids := make([]jmap.ID, len(ids))
	for i, id := range ids {
		jids[i] = jmap.ID(id)
	}
	req := &jmap.Request{}
	tag := req.Invoke(&email.Get{Account: m.id, IDs: jids, Properties: []string{"id", "mailboxIds"}})
	resp, err := m.c.Do(ctx, req)
	if err != nil {
		return err
	}
	data, err := jmapc.Result[*email.GetResponse](resp, tag)
	if err != nil {
		return err
	}
	if len(data.NotFound) > 0 {
		return fmt.Errorf("cannot verify mailbox rights: some emails are not visible")
	}
	for _, e := range data.List {
		for id := range e.MailboxIDs {
			if seen {
				if err := requireRight(boxes[id], "maySetSeen", func(r *mailbox.Rights) bool { return r.MaySetSeen }); err != nil {
					return err
				}
			}
			if keywords {
				if err := requireRight(boxes[id], "maySetKeywords", func(r *mailbox.Rights) bool { return r.MaySetKeywords }); err != nil {
					return err
				}
			}
			if remove && (target == nil || id != target.ID) {
				if err := requireRight(boxes[id], "mayRemoveItems", func(r *mailbox.Rights) bool { return r.MayRemoveItems }); err != nil {
					return err
				}
			}
		}
		if target != nil && !e.MailboxIDs[target.ID] {
			if err := requireRight(target, "mayAddItems", func(r *mailbox.Rights) bool { return r.MayAddItems }); err != nil {
				return err
			}
		}
	}
	return nil
}
