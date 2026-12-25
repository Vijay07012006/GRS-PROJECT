import SessionGate from './SessionGate';
export default function ProtectedAdmin(){return <SessionGate role="Admin" login="/admin-login"/>;}
