import {Link} from 'react-router-dom';
import './workflow.css';
export default function Landing({publicOnly=false}){
 return <main className="grs-landing">
  <Link to="/" className="grs-brand"><span className="grs-mark">G</span><span>GRS <small>Grievance redressal system</small></span></Link>
  <section className="grs-landing-hero"><p className="grs-eyebrow">INSTITUTIONAL CASE OPERATIONS</p><h1>Concerns deserve clarity. Resolutions deserve accountability.</h1><p>A structured grievance workflow for institutions: students submit concerns, authorized staff triage and resolve cases, and supervisors verify decisions without exposing unrelated records.</p>
   <div className="grs-buttons"><Link to="/demo" className="grs-primary">Explore interactive demo →</Link>{!publicOnly&&<><Link to="/login" className="grs-secondary">Student sign in</Link><Link to="/admin-login" className="grs-secondary">Staff sign in</Link></>}</div>
  </section>
  <section className="grs-landing-grid">
   <article className="grs-card"><p className="grs-eyebrow">01 · ACCESS</p><h2>Scope before visibility</h2><p>Verified institution membership and assignment boundaries control access to sensitive grievances.</p></article>
   <article className="grs-card"><p className="grs-eyebrow">02 · WORKFLOW</p><h2>Clear case ownership</h2><p>Intake, assignment, investigation, resolution proposals, review and reopening have explicit responsibilities.</p></article>
   <article className="grs-card"><p className="grs-eyebrow">03 · EVIDENCE</p><h2>Track decisions safely</h2><p>Revision-aware transitions and a redacted audit view support accountable case handling.</p></article>
  </section>
  <div className="grs-banner">{publicOnly?"Fictional portfolio simulation. No accounts, live records, messages or server operations are connected.":"Portfolio engineering pilot. Public demo uses fictional data only. The protected workflow remains gated until real database, browser and deployment checks pass."}</div>
 </main>;
}
