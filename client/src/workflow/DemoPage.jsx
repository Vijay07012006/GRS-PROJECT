import {useState} from 'react';
import Workspace from './Workspace';
import {roleLabels} from './presentation';
import {makeDemoCases,visibleDemoRows,demoDetail,demoAction,addDemoCase,demoOptions} from './demoModel';

export default function DemoPage({publicOnly=false}){
 const [role,setRole]=useState('Student'),[cases,setCases]=useState(makeDemoCases),[selected,setSelected]=useState(null),[error,setError]=useState(''),[resetVersion,setResetVersion]=useState(0);
 const rows=visibleDemoRows(cases,role),detail=demoDetail(cases,role,selected);
 return <Workspace key={resetVersion} demo publicOnly={publicOnly} contexts={Object.entries(roleLabels).map(([id,name])=>({id,name}))} scope={role} role={role} rows={rows} detail={detail} resolvers={demoOptions} error={error}
  onScope={v=>{setRole(v);setSelected(null);setError('');}} onRefresh={()=>{setSelected(null);setError('');}} onSelect={setSelected}
  onCreate={async body=>{setCases(v=>addDemoCase(v,body));return true;}}
  onTransition={async(id,revision,action,input)=>{try{const out=demoAction(cases,role,id,revision,action,input);setCases(out);setError('');return true;}catch(e){setError(e.message);return false;}}}
  onDemoReset={()=>{setCases(makeDemoCases());setSelected(null);setError('');if(publicOnly)setResetVersion(v=>v+1);}}/>;
}
