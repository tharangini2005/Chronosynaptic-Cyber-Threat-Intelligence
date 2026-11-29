import {
  useEffect,
  useState
} from "react";

import {
  Network,
  Target,
  RadioTower,
  ShieldAlert,
  Brain,
  Activity,
  GitBranch,
  Server,
  AlertTriangle
} from "lucide-react";


const API =
  "http://127.0.0.1:8000";


function AttackAnalysis() {

  const [data, setData] =
    useState(null);


  useEffect(() => {

    const loadData = async () => {

      try {

        const response =
          await fetch(
            `${API}/api/attack-analysis`
          );

        const result =
          await response.json();

        setData(result);

      } catch (error) {

        console.error(
          "Attack analysis error:",
          error
        );

      }

    };


    loadData();

    const interval =
      setInterval(
        loadData,
        10000
      );

    return () =>
      clearInterval(interval);

  }, []);


  const incident =
    data?.incidents?.[0];


  return (

    <div className="page">

      {/* HEADER */}

      <div className="page-header">

        <div>

          <h1>
            Attack Analysis
          </h1>

          <p>
            Network attack intelligence and behavioral analysis
          </p>

        </div>

      </div>


      {/* ANALYSIS CARDS */}

      <div className="analysis-grid">

        <AnalysisCard

          icon={<Network size={28} />}

          title="Attack Types"

          items={
            data
              ? Object.entries(
                  data.attack_types || {}
                ).map(
                  ([name, count]) => ({
                    label: name,
                    value: count
                  })
                )
              : []
          }

        />


        <AnalysisCard

          icon={<Target size={28} />}

          title="Top Source IPs"

          items={
            data?.top_source_ips
              ? data.top_source_ips.map(
                  item => ({
                    label: item.ip,
                    value: item.count
                  })
                )
              : []
          }

        />


        <AnalysisCard

          icon={<RadioTower size={28} />}

          title="Target Ports"

          items={
            data?.top_ports
              ? data.top_ports.map(
                  item => ({
                    label: `Port ${item.port}`,
                    value: item.count
                  })
                )
              : []
          }

        />

      </div>


      {/* ATTACK RECONSTRUCTION */}

      {incident && (

        <div className="dashboard-card attack-chain-card">

          <div className="analysis-title">

            <GitBranch size={28} />

            <div>

              <h2>
                Attack Reconstruction
              </h2>

              <p>
                Evidence-based reconstruction of the detected network event
              </p>

            </div>

          </div>


          {/* INCIDENT SUMMARY */}

          <div className="incident-summary">

            <div>

              <span>
                Incident ID
              </span>

              <strong>
                {incident.incident_id}
              </strong>

            </div>


            <div>

              <span>
                Attack Type
              </span>

              <strong>
                {incident.attack_type}
              </strong>

            </div>


            <div>

              <span>
                Risk Level
              </span>

              <strong className="critical-text">
                {incident.risk_level}
              </strong>

            </div>

          </div>


          {/* ATTACK CHAIN */}

          <div className="attack-chain">

            {/* STAGE 1 */}

            <ChainStage

              number="01"

              icon={<Server size={24} />}

              title="Source Activity"

              description={
                `Traffic originated from ${incident.source_ip}`
              }

              detail={
                `${incident.total_suspicious_flows} suspicious network flows`
              }

            />


            <ChainArrow />


            {/* STAGE 2 */}

            <ChainStage

              number="02"

              icon={<RadioTower size={24} />}

              title="Port Scanning"

              description={
                `${incident.unique_destination_ports} unique destination ports detected`
              }

              detail={
                `Port range ${incident.port_range?.minimum}–${incident.port_range?.maximum}`
              }

            />


            <ChainArrow />


            {/* STAGE 3 */}

            <ChainStage

              number="03"

              icon={<Activity size={24} />}

              title="Behavior Analysis"

              description={
                `Behavior classified as ${incident.behavior_analysis?.behavior_prediction}`
              }

              detail={
                `Behavior score: ${incident.behavior_analysis?.behavior_score}`
              }

            />


            <ChainArrow />


            {/* STAGE 4 */}

            <ChainStage

              number="04"

              icon={<Brain size={24} />}

              title="ML Analysis"

              description={
                "Machine-learning prediction"
              }

              detail={
                formatMLPrediction(
                  incident.machine_learning?.predictions
                )
              }

            />


            <ChainArrow />


            {/* STAGE 5 */}

            <ChainStage

              number="05"

              icon={<ShieldAlert size={24} />}

              title="Decision Fusion"

              description={
                "Behavioral and ML evidence combined"
              }

              detail={
                incident.final_verdict
              }

            />


            <ChainArrow />


            {/* STAGE 6 */}

            <ChainStage

              number="06"

              icon={<AlertTriangle size={24} />}

              title="Security Incident"

              description={
                `${incident.attack_type} attack detected`
              }

              detail={
                `Risk: ${incident.risk_level}`
              }

            />

          </div>


          {/* BEHAVIOR METRICS */}

          <div className="behavior-metrics">

            <h3>
              Behavioral Evidence
            </h3>


            <div className="metrics-grid">

              <Metric

                label="Behavior Score"

                value={
                  incident.behavior_analysis?.behavior_score
                }

              />


              <Metric

                label="Port Diversity"

                value={
                  incident.behavior_analysis?.port_diversity
                }

              />


              <Metric

                label="Sequential Port Ratio"

                value={
                  incident.behavior_analysis?.sequential_port_ratio
                }

              />


              <Metric

                label="Port Entropy"

                value={
                  incident.behavior_analysis?.port_entropy
                }

              />

            </div>

          </div>


          {/* FINAL VERDICT */}

          <div className="final-verdict">

            <div>

              <h3>
                Final Verdict
              </h3>

              <p>
                {incident.final_verdict}
              </p>

            </div>


            <div className="verdict-badge">

              {incident.risk_level}

            </div>

          </div>

        </div>

      )}


      {/* SECURITY INCIDENTS */}

      <div className="dashboard-card">

        <h2>
          Security Incidents
        </h2>


        {data?.incidents?.map(
          (currentIncident, index) => (

            <div
              className="incident-card"
              key={index}
            >

              <div>

                <h3>

                  {currentIncident.incident_id ||
                    `INCIDENT-${index + 1}`}

                </h3>

                <p>

                  Attack Type:

                  {" "}

                  <strong>

                    {currentIncident.attack_type ||
                      currentIncident.final_decision ||
                      "Unknown"}

                  </strong>

                </p>

              </div>


              <span className="critical-badge">

                {currentIncident.risk_level ||
                  currentIncident.risk ||
                  "CRITICAL"}

              </span>

            </div>

          )
        )}

      </div>

    </div>

  );

}


/* ============================================================
   ANALYSIS CARD
============================================================ */

function AnalysisCard({

  icon,
  title,
  items

}) {

  return (

    <div className="dashboard-card analysis-card">

      <div className="analysis-title">

        {icon}

        <h2>
          {title}
        </h2>

      </div>


      {items.length === 0 ? (

        <p className="empty-text">
          No data available
        </p>

      ) : (

        items.map(
          (item, index) => (

            <div
              className="analysis-row"
              key={index}
            >

              <span>
                {item.label}
              </span>

              <strong>
                {item.value}
              </strong>

            </div>

          )
        )

      )}

    </div>

  );

}


/* ============================================================
   ATTACK CHAIN STAGE
============================================================ */

function ChainStage({

  number,
  icon,
  title,
  description,
  detail

}) {

  return (

    <div className="chain-stage">

      <div className="stage-number">
        {number}
      </div>


      <div className="stage-icon">
        {icon}
      </div>


      <h3>
        {title}
      </h3>


      <p>
        {description}
      </p>


      <small>
        {detail}
      </small>

    </div>

  );

}


/* ============================================================
   CHAIN ARROW
============================================================ */

function ChainArrow() {

  return (

    <div className="chain-arrow">
      →
    </div>

  );

}


/* ============================================================
   METRIC
============================================================ */

function Metric({

  label,
  value

}) {

  return (

    <div className="metric-box">

      <span>
        {label}
      </span>

      <strong>
        {value ?? "N/A"}
      </strong>

    </div>

  );

}


/* ============================================================
   ML PREDICTION FORMATTER
============================================================ */

function formatMLPrediction(predictions) {

  if (!predictions) {
    return "No ML prediction available";
  }


  const entries =
    Object.entries(predictions);


  if (entries.length === 0) {
    return "No ML prediction available";
  }


  return entries
    .map(
      ([label, count]) =>
        `${label}: ${count}`
    )
    .join(", ");

}


export default AttackAnalysis;