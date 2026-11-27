import { Link, Navigate, Outlet } from "react-router-dom";
import { token } from "../api/client";

export default function Layout() {
  if (!token()) return <Navigate to="/login" replace />;
  return (
    <div className="layout">
      <nav className="sidebar">
        <h3>SentinelAI</h3>
        <Link to="/">Live monitor</Link>
        <Link to="/alerts">Alerts</Link>
        <Link to="/incidents">Incidents</Link>
        <Link to="/approvals">Approval queue</Link>
        <Link to="/analytics">Analytics</Link>
        <Link to="/admin">Admin</Link>
      </nav>
      <main className="content">
        <Outlet />
      </main>
    </div>
  );
}
