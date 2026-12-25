import {useMemo} from 'react';
import {createTotpQr} from './totpQr';

export default function EnrollmentQr({email,setupKey}){
 const qr=useMemo(()=>createTotpQr(email,setupKey),[email,setupKey]);
 if(!qr)return <p role="status">QR could not be prepared. Use the manual setup key instead.</p>;
 return <svg className="auth-qr" role="img" aria-label="Private authenticator enrollment QR code" viewBox={'0 0 '+qr.size+' '+qr.size} shapeRendering="crispEdges">
  <rect width={qr.size} height={qr.size} fill="#fff"/>
  <path d={qr.path} fill="#000"/>
 </svg>;
}
