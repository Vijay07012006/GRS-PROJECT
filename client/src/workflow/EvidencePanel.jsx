import {useEffect,useRef,useState} from 'react';
import {apiFetch} from '../lib/session';
const MAX_BYTES=16384;
const available=(role,state)=>role==='Student'?['submitted','triaged','assigned','in_progress','awaiting_student','reopened'].includes(state):role==='Resolver'&&['assigned','in_progress','awaiting_student'].includes(state);
export default function EvidencePanel({scope,detail,role,busy,onUpload}){
 const [items,setItems]=useState([]),[error,setError]=useState(''),[loading,setLoading]=useState(true),[listOk,setListOk]=useState(false),[file,setFile]=useState(null),[reading,setReading]=useState(false);
 const input=useRef(null),active=useRef(false);
 const endpoint='/api/v2/institutions/'+encodeURIComponent(scope)+'/cases/'+encodeURIComponent(detail.id)+'/evidence';
 useEffect(()=>{const c=new AbortController();active.current=true;
  async function load(){try{const response=await apiFetch(endpoint,{signal:c.signal});if(!response.ok)throw Error('Evidence is unavailable in your current scope.');const data=await response.json();if(!Array.isArray(data.items))throw Error('Evidence unavailable.');if(!c.signal.aborted){setItems(data.items);setListOk(true);}}catch(e){if(!c.signal.aborted){setItems([]);setError(e.message);}}finally{if(!c.signal.aborted)setLoading(false);}}
  load();return()=>{active.current=false;c.abort();};
 },[endpoint]);
 async function upload(e){
  e.preventDefault();setError('');
  if(!file||!file.name.endsWith('.txt')||file.size<1||file.size>MAX_BYTES){setError('Choose a synthetic .txt file from 1 byte to 16 KiB.');return;}
  setReading(true);
  try{const value=await file.arrayBuffer();const text=new TextDecoder('utf-8',{fatal:true}).decode(value);if(!active.current)return;
   if(await onUpload(detail.id,detail.revision,{filename:file.name,text})){setFile(null);if(input.current)input.current.value='';}
  }catch{if(active.current)setError('The file must contain valid UTF-8 text.');}
  finally{if(active.current)setReading(false);}
 }
 return <div className="grs-muted-box grs-evidence"><h3>Private case evidence <small>· Synthetic pilot</small></h3><p>Plain UTF-8 text only. No personal data, credentials, links or binary files. Downloads are restricted to your current case permissions.</p>
 {loading?<p role="status">Loading evidence…</p>:items.length?<ul>{items.map(item=><li key={item.id}><a href={endpoint+'/'+encodeURIComponent(item.id)} download>{item.filename}</a> <small>{item.byteLength} bytes</small></li>)}</ul>:!error?<p>No evidence attached.</p>:null}
 {error&&<p role="alert">{error}</p>}
 {!loading&&listOk&&items.length<5&&available(role,detail.state)&&<form className="grs-form" onSubmit={upload}><label>Attach a fictional text file<input ref={input} type="file" accept=".txt,text/plain" onChange={e=>setFile(e.target.files?.[0]||null)} disabled={busy||reading}/></label><button type="submit" disabled={busy||reading||!file}>{reading?'Reading…':'Attach evidence'}</button><small>{items.length}/5 files · maximum 16 KiB per file</small></form>}
 </div>;
}
