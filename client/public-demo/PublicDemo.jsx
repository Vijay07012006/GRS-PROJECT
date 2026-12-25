import {HashRouter,Routes,Route,Navigate} from 'react-router-dom';
import DemoPage from '../src/workflow/DemoPage';
import Landing from '../src/workflow/Landing';
export default function PublicDemo(){
 return <HashRouter><Routes><Route path="/" element={<Landing publicOnly/>}/><Route path="/demo" element={<DemoPage publicOnly/>}/><Route path="*" element={<Navigate to="/demo" replace/>}/></Routes></HashRouter>;
}
