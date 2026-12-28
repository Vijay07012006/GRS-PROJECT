import { BrowserRouter, Route, Routes } from 'react-router-dom';
import {lazy,Suspense} from 'react';
import './App.css';

// COMPONENTS
import Protected from './Components/Protected';
import ProtectedAdmin from './Components/ProtectedAdmin';

// GENERAL PAGES
import Landing from './workflow/Landing';
import WorkflowPage from './workflow/WorkflowPage';
import DemoPage from './workflow/DemoPage';
import SessionGate from './Components/SessionGate';
import AcceptInvitation from './workflow/AcceptInvitation';
import StaffRecovery from './workflow/StaffRecovery';

// ADMIN PAGES
import AdminDashboard from './pages/admin/AdminDashboard';
const AdminLogin=lazy(()=>import('./pages/admin/AdminLogin'));
import AdLogout from './pages/admin/AdLogout';

// STUDENT PAGES
import StudentDashboard from './pages/student/StudentDashboard';
import Register from './pages/student/Register';
const Login=lazy(()=>import('./pages/student/Login'));
import Logout from './pages/student/Logout';

function App() {
  return (
    <BrowserRouter>
      <Suspense fallback={<main role="status" style={{padding:"2rem",textAlign:"center"}}>Loading secure workspace…</main>}>
      <Routes>

        {/* PUBLIC ROUTES */}
        <Route path='/' element={<Landing />} />
        <Route path='/demo' element={<DemoPage />} />
        <Route element={<SessionGate workflow login='/login'/>}><Route path='/workflow' element={<WorkflowPage/>}/></Route>
        <Route element={<SessionGate workflow role='Admin' login='/admin-login'/>}><Route path='/accept-invitation' element={<AcceptInvitation/>}/></Route>
        <Route path='/login' element={<Login />} />
        <Route path='/register' element={<Register />} />
        <Route path='/admin-login' element={<AdminLogin />} />
        <Route path='/recover-staff' element={<StaffRecovery key='staff' />} />
        <Route path='/recover-student' element={<StaffRecovery key='student' student />} />

        {/* ADMIN ROUTES */}
        <Route element={<ProtectedAdmin />}>
          <Route path='/admin-dashboard' element={<AdminDashboard />} />
          <Route path='/admin-logout' element={<AdLogout />} />
        </Route>

        {/* STUDENT PROTECTED ROUTES */}
        <Route path='/student' element={<Protected />}>
          {/* Default student dashboard */}
          <Route index element={<StudentDashboard />} />

          {/* Correct nested paths */}
          <Route path='dashboard' element={<StudentDashboard />} />
          <Route path='logout' element={<Logout />} />
        </Route>

        {/* 404 PAGE */}
        <Route
          path='*'
          element={
            <div style={{ padding: '50px', textAlign: 'center' }}>
              <h2>404 - Page Not Found</h2>
            </div>
          }
        />

      </Routes>
      </Suspense>
    </BrowserRouter>
  );
}

export default App;