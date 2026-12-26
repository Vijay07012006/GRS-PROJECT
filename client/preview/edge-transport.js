// Static edge entry: exact namespace only; no runtime name selection or fallback.
import {createTransport,cookieState} from './transport-core.js';
export {cookieState,mapStaffRequest} from './transport-core.js';
export function createEdgeTransport({fetchImpl,readCookie,onSessionChange}){
 if(typeof readCookie!=='function')throw Error('Unavailable');
 return createTransport({fetchImpl,onSessionChange,sessionCookie:()=>cookieState(readCookie(),'__Host-grs_edge_csrf'),accountCookie:()=>cookieState(readCookie(),'__Host-grs_edge_account_csrf')});
}
