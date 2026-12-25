import {useEffect,useState} from 'react';
import {Link,Navigate,Outlet} from 'react-router-dom';
import {apiFetch,clearIdentity,setIdentity} from '../lib/session';

export default function SessionGate({role,login,workflow=false}){
 const [status,setStatus]=useState('checking');
 useEffect(()=>{
   const controller=new AbortController();
   async function check(){
     try{
       const response=await apiFetch('/api/auth/session',{signal:controller.signal});
       const data=response.ok?await response.json():null;
       if(controller.signal.aborted)return;
       if(!data||!(role?data.role===role:['Student','Admin'].includes(data.role))||typeof data.id!=='string'){clearIdentity();setStatus('denied');return;}
       setIdentity(data);setStatus(workflow&&!data.workflowEnabled?'disabled':!workflow&&data.workflowEnabled?'pilot':'allowed');
     }catch{
       if(!controller.signal.aborted){clearIdentity();setStatus('unavailable');}
     }
   }
   check();
   return()=>controller.abort();
 },[role,workflow]);
 if(status==='disabled')return <main className='grs-empty'><h1>Protected workflow is not enabled</h1><p>This pilot remains gated until release verification.</p><Link to='/demo'>Explore the fictional demo</Link></main>;
 if(status==='pilot')return <Navigate to='/workflow' replace/>;
 if(status==='denied')return <Navigate to={login} replace/>;
 if(status==='unavailable')return <main role="alert"><p>Unable to verify your session. Please retry.</p><button onClick={()=>window.location.reload()}>Retry</button></main>;
 if(status!=='allowed')return <main role="status">Verifying session…</main>;
 return <Outlet/>;
}
