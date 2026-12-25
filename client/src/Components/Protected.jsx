import SessionGate from './SessionGate';
export default function Protected(){return <SessionGate role="Student" login="/login"/>;}
