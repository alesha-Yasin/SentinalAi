import { createBrowserRouter } from "react-router-dom";
import Layout from "./components/Layout";
import Login from "./pages/Login";
import LiveMonitor from "./pages/LiveMonitor";
import Alerts from "./pages/Alerts";
import Incidents from "./pages/Incidents";
import ApprovalQueue from "./pages/ApprovalQueue";
import Analytics from "./pages/Analytics";
import Admin from "./pages/Admin";

export const router = createBrowserRouter([
  { path: "/login", element: <Login /> },
  {
    path: "/",
    element: <Layout />,
    children: [
      { index: true, element: <LiveMonitor /> },
      { path: "alerts", element: <Alerts /> },
      { path: "incidents", element: <Incidents /> },
      { path: "approvals", element: <ApprovalQueue /> },
      { path: "analytics", element: <Analytics /> },
      { path: "admin", element: <Admin /> },
    ],
  },
]);
