import {useEffect,useState} from 'react';
import {apiFetch} from '../lib/session';
import {dateTimeLabel,labelState,parseReport} from './presentation';

export default function ReportingPanel({scope,role}){
 const [days,setDays]=useState('30'),[refresh,setRefresh]=useState(0),[report,setReport]=useState(null),[error,setError]=useState(''),[loading,setLoading]=useState(true);
 useEffect(()=>{
  const c=new AbortController();
  async function load(){setLoading(true);setReport(null);setError('');
   try{
    const response=await apiFetch('/api/v2/institutions/'+encodeURIComponent(scope)+'/reports/summary?days='+days,{signal:c.signal});
    if(!response.ok){const data=await response.json().catch(()=>null);throw Error(data?.error==='REPORT_TOO_LARGE'?'Too many records for this pilot report. Select a shorter period.':'Report unavailable. Verify your current access and retry.');}
    const result=parseReport(await response.json(),role,Number(days));if(!c.signal.aborted)setReport(result);
   }catch(e){if(!c.signal.aborted)setError(e.message);}
   finally{if(!c.signal.aborted)setLoading(false);}
  }
  load();return()=>c.abort();
 },[scope,role,days,refresh]);
 return <section className="grs-card grs-report" aria-label="Scoped case report">
  <div className="grs-card-header"><div><p className="grs-eyebrow">SERVER-VERIFIED REPORT</p><h2>Case activity snapshot</h2><p>Cases filed during the selected period, grouped by current status in your current authorized scope. Independent of register filters and pagination.</p></div><span className="grs-badge">Aggregate only</span></div>
  <div className="grs-report-controls"><label>Filing period<select value={days} onChange={e=>setDays(e.target.value)} disabled={loading}><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option></select></label><button className="grs-secondary" onClick={()=>setRefresh(x=>x+1)} disabled={loading}>Refresh report</button></div>
  {loading?<p role="status" className="grs-placeholder">Calculating scoped totals…</p>:error?<p role="alert" className="grs-error">{error}</p>:report&&<>
   <p className="grs-report-period">{dateTimeLabel(report.from)} – {dateTimeLabel(report.asOf)} <span>· Snapshot, not a historical trend</span></p>
   <div className="grs-report-overview"><div className="grs-metric"><span>Filed within window</span><strong>{report.total}</strong><small>All matching cases in your current scope</small></div>{report.sla&&<><div className="grs-metric"><span>Overdue</span><strong>{report.sla.overdue}</strong><small>Active, not yet escalated</small></div><div className="grs-metric"><span>Escalated</span><strong>{report.sla.escalated}</strong><small>Active cases escalated</small></div><div className="grs-metric"><span>SLA unknown</span><strong>{report.sla.unknown}</strong><small>Active missing valid deadline</small></div></>}</div>
   {report.total===0?<p className="grs-placeholder">No cases were filed in this period within your authorized scope.</p>:<ul className="grs-report-bars" aria-label="Count by current status">{report.states.map(item=><li key={item.state}><span>{labelState(item.state)}</span><div className="grs-report-track" aria-hidden="true"><div style={{width:(item.count/report.total*100)+'%'}}/></div><strong>{item.count}</strong></li>)}</ul>}
   {role==='Auditor'&&<p className="grs-admin-hint">Only redacted state counts are available to auditors; no case content or SLA information.</p>}
  </>}
 </section>;
}
