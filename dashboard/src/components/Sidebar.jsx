import {
  NavLink
} from "react-router-dom";

import {

  LayoutDashboard,
  Activity,
  ShieldAlert,
  Network,
  FileText,
  ShieldCheck

} from "lucide-react";


function Sidebar() {

  const navigation = [

    {
      name: "Dashboard",
      path: "/",
      icon: LayoutDashboard
    },

    {
      name: "Live Monitoring",
      path: "/live-monitoring",
      icon: Activity
    },

    {
      name: "Threat Detection",
      path: "/threat-detection",
      icon: ShieldAlert
    },

    {
      name: "Attack Analysis",
      path: "/attack-analysis",
      icon: Network
    },

    {
      name: "System Logs",
      path: "/system-logs",
      icon: FileText
    }

  ];


  return (

    <aside className="sidebar">

      <div className="sidebar-logo">

        <div className="logo-icon">
          <ShieldCheck size={28} />
        </div>

        <div>

          <h2>CyberGuard AI</h2>

          <span>
            Threat Intelligence
          </span>

        </div>

      </div>


      <div className="sidebar-divider" />


      <nav className="sidebar-nav">

        {navigation.map((item) => {

          const Icon = item.icon;

          return (

            <NavLink

              key={item.path}

              to={item.path}

              end={item.path === "/"}

              className={({ isActive }) =>
                `nav-item ${
                  isActive
                    ? "active"
                    : ""
                }`
              }

            >

              <Icon size={20} />

              <span>
                {item.name}
              </span>

            </NavLink>

          );

        })}

      </nav>


      <div className="sidebar-footer">

        <div className="system-status">

          <span className="status-dot" />

          <div>

            <strong>
              AI Engine Active
            </strong>

            <small>
              Real-time protection
            </small>

          </div>

        </div>

      </div>

    </aside>

  );

}


export default Sidebar;