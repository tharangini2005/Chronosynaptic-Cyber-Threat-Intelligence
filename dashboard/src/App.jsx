import {
  BrowserRouter,
  Routes,
  Route
} from "react-router-dom";

import Sidebar from "./components/Sidebar";

import Dashboard from "./pages/Dashboard";
import LiveMonitoring from "./pages/LiveMonitoring";
import ThreatDetection from "./pages/ThreatDetection";
import AttackAnalysis from "./pages/AttackAnalysis";
import SystemLogs from "./pages/SystemLogs";

import "./App.css";


function App() {

  return (

    <BrowserRouter>

      <div className="app-container">

        <Sidebar />

        <main className="main-content">

          <Routes>

            <Route
              path="/"
              element={<Dashboard />}
            />

            <Route
              path="/live-monitoring"
              element={<LiveMonitoring />}
            />

            <Route
              path="/threat-detection"
              element={<ThreatDetection />}
            />

            <Route
              path="/attack-analysis"
              element={<AttackAnalysis />}
            />

            <Route
              path="/system-logs"
              element={<SystemLogs />}
            />

          </Routes>

        </main>

      </div>

    </BrowserRouter>

  );
}


export default App;