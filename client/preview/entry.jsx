import {createRoot} from 'react-dom/client';
import {App as WorkspaceApp} from './app.jsx';
import {createPreviewTransport} from './transport.js';
export {SignIn,Workspace} from './app.jsx';
export function App(){return <WorkspaceApp transportFactory={createPreviewTransport}/>;}
createRoot(document.getElementById('root')).render(<App/>);
