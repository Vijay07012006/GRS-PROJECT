export const THEME_PREFERENCE_KEY='grs-theme-preference';
export const themeOptions=['system','light','dark'];
export function normalizeTheme(value){return themeOptions.includes(value)?value:'system';}
export function readTheme(storage){try{return normalizeTheme(storage?.getItem(THEME_PREFERENCE_KEY));}catch{return 'system';}}
export function saveTheme(storage,value){try{storage?.setItem(THEME_PREFERENCE_KEY,normalizeTheme(value));}catch{/* Preference can still be used for this session. */}}
export function effectiveTheme(preference,prefersDark=false){return normalizeTheme(preference)==='system'?(prefersDark?'dark':'light'):normalizeTheme(preference);}
export function passwordProblem(currentPassword,newPassword,confirmation,code){
 if(typeof currentPassword!=='string'||!currentPassword||new TextEncoder().encode(currentPassword).length>72)return 'Enter your current password.';
 if(typeof newPassword!=='string'||newPassword.length<16||new TextEncoder().encode(newPassword).length>72||/^\s+$/.test(newPassword)||newPassword.includes('\u0000'))return 'Choose a new password of at least 16 characters and at most 72 UTF-8 bytes.';
 if(newPassword===currentPassword)return 'Choose a password different from your current password.';
 if(newPassword!==confirmation)return 'The new passwords do not match.';
 if(typeof code!=='string'||!/^\d{6}$/.test(code))return 'Enter a fresh 6-digit authenticator code.';
 return '';
}
