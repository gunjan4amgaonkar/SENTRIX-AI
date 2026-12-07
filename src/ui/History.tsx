import { LuTrash2, LuDownload, LuHistory } from 'react-icons/lu';
import { Card, Sev, catLabel, fmtDate } from './kit';
import { actions, useStore } from './store';
import { downloadReport } from './pdf';

export function History() {
  const s = useStore(); const H = s.history;
  return (
    <div className="wrap">
      <div className="page-head row wrap-r" style={{ alignItems: 'flex-end' }}><div><h2>Evidence History</h2><p>Every analysis from this browser, stored locally (and mirrored to the optional backend when it is running). Nothing leaves your machine otherwise.</p></div><span className="sp" /><button className="btn danger" disabled={!H.length} onClick={() => { if (confirm('Delete all analysis history from this browser?')) actions.clearHistory(); }}><LuTrash2 size={15} /> Clear history</button></div>
      <Card flat pad={false}>
        {!H.length ? <div className="empty"><LuHistory size={34} /><div><b>No history yet</b></div><div>Analyze evidence and it will be listed here.</div></div> : (
          <div style={{ overflow: 'auto' }}><table className="tbl" data-testid="history-table">
            <thead><tr><th>When</th><th>Evidence</th><th>Severity</th><th>Score</th><th>Category</th><th>Entities</th><th>Linked</th><th /></tr></thead>
            <tbody>{H.map(h => (
              <tr key={h.id} onClick={() => actions.open(h.id)}>
                <td className="mono dim" style={{ whiteSpace: 'nowrap' }}>{fmtDate(h.createdAt)}</td><td><div className="trunc">{h.original.replace(/\s+/g, ' ')}</div></td>
                <td><Sev s={h.score.severity} /></td><td className="mono">{h.score.total}</td><td>{catLabel(h.category.primary.id)}</td><td className="mono">{h.entities.length}</td><td className="mono">{h.matches.filter(m => m.kind === 'identifier').length}</td>
                <td style={{ whiteSpace: 'nowrap' }}><button className="btn sm ghost" title="Export PDF" aria-label="Export PDF" onClick={e => { e.stopPropagation(); downloadReport(h).catch(err => actions.toast('PDF failed: ' + err)); }}><LuDownload size={15} /></button>
                  <button className="btn sm ghost hist-del" title="Delete" aria-label="Delete" onClick={e => { e.stopPropagation(); actions.remove(h.id); }}><LuTrash2 size={15} /></button></td>
              </tr>))}</tbody></table></div>
        )}
      </Card>
    </div>
  );
}
