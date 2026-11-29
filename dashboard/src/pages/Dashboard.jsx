import {
  useEffect,
  useState
} from "react";

import {
  ShieldAlert,
  Activity,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  Server,
  Play,
  LoaderCircle
} from "lucide-react";


import {

  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid

} from "recharts";


const API =
  "http://127.0.0.1:8000";


function Dashboard() {

  const [data, setData] =
    useState(null);

  const [loading, setLoading] =
    useState(true);

    const [pipelineRunning, setPipelineRunning] =
  useState(false);

const [pipelineMessage, setPipelineMessage] =
  useState("");


  const loadDashboard = async () => {

    try {

      setLoading(true);

      const response =
        await fetch(
          `${API}/api/dashboard/summary`
        );

      const result =
        await response.json();

      setData(result);

    } catch (error) {

      console.error(
        "Dashboard API error:",
        error
      );

    } finally {

      setLoading(false);

    }

  };
  const runPipeline = async () => {
  try {
    setPipelineRunning(true);
    setPipelineMessage("Detection pipeline is running...");

    const response = await fetch(
      `${API}/api/run-pipeline`,
      {
        method: "POST"
      }
    );

    const result = await response.json();

    if (result.status === "COMPLETED") {
      setPipelineMessage(
        "Detection pipeline completed successfully."
      );

      await loadDashboard();
    } else {
      setPipelineMessage(
        result.message || "Pipeline execution failed."
      );
    }

  } catch (error) {
    console.error(
      "Pipeline error:",
      error
    );

    setPipelineMessage(
      "Unable to run detection pipeline."
    );

  } finally {
    setPipelineRunning(false);
  }
};


  useEffect(() => {

    loadDashboard();

    const interval =
      setInterval(
        loadDashboard,
        10000
      );

    return () =>
      clearInterval(interval);

  }, []);


  if (loading && !data) {

    return (

      <div className="page loading-page">

        <h2>
          Loading Security Dashboard...
        </h2>

      </div>

    );

  }


  const threatDistribution =
    data?.threat_distribution
      ? Object.entries(
          data.threat_distribution
        ).map(
          ([name, value]) => ({
            name,
            value
          })
        )
      : [];


  const attackData =
    threatDistribution.map(
      (item) => ({

        attack: item.name,

        flows: item.value

      })
    );


  const COLORS = [
    "#ff4d4f",
    "#f59e0b",
    "#8b5cf6",
    "#22c55e",
    "#06b6d4"
  ];


  return (

    <div className="page">

      {/* HEADER */}

      <div className="page-header">

        <div>

          <h1>
            Security Operations Center
          </h1>

          <p>
            AI-powered real-time cyber threat
            detection and analysis
          </p>

        </div>

 {pipelineMessage && (
  <div
    style={{
      marginBottom: "20px",
      padding: "12px 16px",
      borderRadius: "10px",
      background: "rgba(99, 102, 241, 0.12)",
      border: "1px solid rgba(99, 102, 241, 0.3)",
      color: "#c7d2fe"
    }}
  >
    {pipelineMessage}
  </div>
)}
       <div style={{
  display: "flex",
  gap: "12px",
  alignItems: "center"
}}>

  <button
    className="refresh-button"
    onClick={runPipeline}
    disabled={pipelineRunning}
  >
    {pipelineRunning ? (
      <LoaderCircle
        size={18}
        className="spin"
      />
    ) : (
      <Play size={18} />
    )}

    {pipelineRunning
      ? "Running..."
      : "Run Detection"}
  </button>

  <button
    className="refresh-button"
    onClick={loadDashboard}
    disabled={pipelineRunning}
  >
    <RefreshCw size={18} />
    Refresh
  </button>

</div>

      </div>


      {/* STATISTICS */}

      <div className="stats-grid">

        <StatCard

          icon={<ShieldAlert size={28} />}

          title="Critical Threats"

          value={
            data?.critical_threats || 0
          }

          type="critical"

          description="Immediate attention required"

        />


        <StatCard

          icon={<Activity size={28} />}

          title="Total Threat Flows"

          value={
            data?.total_threat_flows || 0
          }

          type="warning"

          description="Detected by AI engine"

        />


        <StatCard

          icon={<AlertTriangle size={28} />}

          title="Security Incidents"

          value={
            data?.security_incidents || 0
          }

          type="purple"

          description="Correlated attack events"

        />


        <StatCard

          icon={<ShieldCheck size={28} />}

          title="Benign Flows"

          value={
            data?.benign_flows || 0
          }

          type="success"

          description="Normal network activity"

        />

      </div>


      {/* CHARTS */}

      <div className="charts-grid">

        <div className="dashboard-card">

          <div className="card-header">

            <div>

              <h2>
                Threat Distribution
              </h2>

              <p>
                AI detection classification overview
              </p>

            </div>

          </div>


          <div className="chart-container">

            <ResponsiveContainer
              width="100%"
              height={300}
            >

              <PieChart>

                <Pie

                  data={threatDistribution}

                  dataKey="value"

                  nameKey="name"

                  cx="50%"

                  cy="50%"

                  innerRadius={70}

                  outerRadius={110}

                  paddingAngle={4}

                >

                  {threatDistribution.map(
                    (entry, index) => (

                      <Cell

                        key={`cell-${index}`}

                        fill={
                          COLORS[
                            index %
                            COLORS.length
                          ]
                        }

                      />

                    )
                  )}

                </Pie>

                <Tooltip />

              </PieChart>

            </ResponsiveContainer>

          </div>


          <div className="chart-legend">

            {threatDistribution.map(
              (item, index) => (

                <div
                  className="legend-item"
                  key={item.name}
                >

                  <span

                    className="legend-color"

                    style={{

                      background:
                        COLORS[
                          index %
                          COLORS.length
                        ]

                    }}

                  />

                  {item.name}: {item.value}

                </div>

              )
            )}

          </div>

        </div>


        <div className="dashboard-card">

          <div className="card-header">

            <div>

              <h2>
                Attack Activity
              </h2>

              <p>
                Detected malicious network flows
              </p>

            </div>

          </div>


          <div className="chart-container">

            <ResponsiveContainer
              width="100%"
              height={300}
            >

              <BarChart
                data={attackData}
              >

                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="#334155"
                />

                <XAxis
                  dataKey="attack"
                  stroke="#94a3b8"
                />

                <YAxis
                  stroke="#94a3b8"
                />

                <Tooltip />

                <Bar
                  dataKey="flows"
                  fill="#8b5cf6"
                  radius={[6, 6, 0, 0]}
                />

              </BarChart>

            </ResponsiveContainer>

          </div>

        </div>

      </div>


      {/* SYSTEM STATUS */}

      <div className="dashboard-card status-card">

        <div>

          <h2>
            <Server size={22} />

            Detection Engine Status
          </h2>

          <p>
            AI Cyber Threat Detection Pipeline
          </p>

        </div>


        <div className="engine-status">

          <span className="pulse-dot" />

          <strong>
            SYSTEM ACTIVE
          </strong>

        </div>

      </div>


      {/* LAST UPDATED */}

      <div className="last-updated">

        Last updated:

        {" "}

        {data?.last_updated || "N/A"}

        {" • "}

        Auto refresh: 10 seconds

      </div>

    </div>

  );

}


function StatCard({

  icon,
  title,
  value,
  type,
  description

}) {

  return (

    <div className="stat-card">

      <div
        className={`stat-icon ${type}`}
      >

        {icon}

      </div>


      <div>

        <p className="stat-title">
          {title}
        </p>

        <h2>
          {value}
        </h2>

        <small>
          {description}
        </small>

      </div>

    </div>

  );

}


export default Dashboard;