import {
  useEffect,
  useState
} from "react";

import {
  Activity,
  Radio,
  Wifi
} from "lucide-react";


const API =
  "http://127.0.0.1:8000";


function LiveMonitoring() {

  const [flows, setFlows] =
    useState([]);


  const loadData = async () => {

    try {

      const response =
        await fetch(
          `${API}/api/live-monitoring`
        );

      const data =
        await response.json();

      setFlows(
        data.recent_flows || []
      );

    } catch (error) {

      console.error(error);

    }

  };


  useEffect(() => {

    loadData();

    const interval =
      setInterval(
        loadData,
        5000
      );

    return () =>
      clearInterval(interval);

  }, []);


  return (

    <div className="page">

      <div className="page-header">

        <div>

          <h1>
            Live Network Monitoring
          </h1>

          <p>
            Real-time AI threat monitoring
          </p>

        </div>

      </div>


      <div className="live-status">

        <div>

          <Radio
            size={30}
          />

          <div>

            <h2>
              LIVE MONITORING ACTIVE
            </h2>

            <p>
              Monitoring network traffic continuously
            </p>

          </div>

        </div>


        <span className="live-indicator">

          LIVE

        </span>

      </div>


      <div className="dashboard-card">

        <h2 className="section-title">

          <Activity size={22} />

          Recent Network Flows

        </h2>


        <div className="table-wrapper">

          <table>

            <thead>

              <tr>

                <th>Source IP</th>
                <th>Source Port</th>
                <th>Destination IP</th>
                <th>Destination Port</th>
                <th>Prediction</th>
                <th>Risk</th>

              </tr>

            </thead>


            <tbody>

              {flows.map(
                (flow, index) => (

                  <tr key={index}>

                    <td>
                      {flow.source_ip || "N/A"}
                    </td>

                    <td>
                      {flow.source_port || "-"}
                    </td>

                    <td>
                      {flow.destination_ip || "N/A"}
                    </td>

                    <td>
                      {flow.destination_port || "-"}
                    </td>

                    <td>

                      <span className="threat-badge">

                        {flow.final_decision || "Unknown"}

                      </span>

                    </td>

                    <td>

                      <span className="critical-badge">

                        {flow.risk || "Unknown"}

                      </span>

                    </td>

                  </tr>

                )
              )}

            </tbody>

          </table>

        </div>

      </div>

    </div>

  );

}


export default LiveMonitoring;