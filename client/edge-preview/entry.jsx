import {createRoot} from 'react-dom/client';
import {App} from '../preview/app.jsx';
import {createEdgeTransport} from '../preview/edge-transport.js';
// This entry is only selected by the distinct edge build. No runtime selector.
createRoot(document.getElementById('root')).render(<App transportFactory={createEdgeTransport}/>);
