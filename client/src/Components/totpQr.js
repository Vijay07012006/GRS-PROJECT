import qrcode from 'qrcode-generator';

// The server has already accepted the password and allocated a fresh, private
// TOTP enrollment challenge. Mirror its canonical ASCII email policy so the
// label unambiguously identifies that account; the label is presentation only.
export function buildTotpUri(email,setupKey){
 if(typeof email!=='string'||email.length>254||typeof setupKey!=='string'||!/^[A-Z2-7]{32}$/.test(setupKey))return null;
 const account=email.trim().toLowerCase(),parts=account.split('@');
 if(parts.length!==2)return null;
 const [local,domain]=parts;
 if(!/^[a-z0-9][a-z0-9._+-]{0,63}$/.test(local)||local.endsWith('.')||local.includes('..')||domain.length>189||!domain.includes('.')||!domain.split('.').every(part=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part)))return null;
 const issuer='GRS';
 return 'otpauth://totp/'+encodeURIComponent(issuer)+':'+encodeURIComponent(account)+'?secret='+setupKey+'&issuer='+encodeURIComponent(issuer)+'&algorithm=SHA1&digits=6&period=30';
}

// Only return deterministic geometry, never embed or return the provisioning
// URI in DOM or a network URL. The QR's geometry is itself sensitive and only
// exists in the rendered view while explicitly revealed during enrollment.
export function createTotpQr(email,setupKey){
 const uri=buildTotpUri(email,setupKey);
 if(!uri)return null;
 try {
  const qr=qrcode(0,'M');qr.addData(uri,'Byte');qr.make();
  const n=qr.getModuleCount(),margin=4;let path='';
  for(let y=0;y<n;y++){
   for(let x=0;x<n;x++){
    if(qr.isDark(y,x))path+='M'+(x+margin)+' '+(y+margin)+'h1v1h-1z';
   }
  }
  return {size:n+2*margin,path};
 }catch{return null;}
}
