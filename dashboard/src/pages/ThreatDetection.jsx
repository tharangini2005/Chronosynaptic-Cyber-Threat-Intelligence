import {
  useEffect,
  useState
} from "react";

import {
  ShieldAlert
} from "lucide-react";


const API =
  "http://127.0.0.1:8000";


function ThreatDetection() {

  const [threats, setThreats] =
    useState([]);


  useEffect(() => {

    fetch(
      `${API}/api/threats`
    )

      .then(
        response =>
          response.json()
      )

      .then(
        data =>
          setThreats(
            data.data || []
          )
      )

      .catch(
        error =>
          console.error(error)
      );

  }, []);


  return (

    <div className="page">

      <div className="page-header">

        <div>

          <h1>
            AI Threat Detection
          </h1>

          <p>
            Machine learning and behavioral analysis results
          </p>

        </div>

      </div>


      <div className="dashboard-card">

        <h2 className="section-title">

          <ShieldAlert size={22} />

          Detected Threat Flows

          <span className="count-badge">

            {threats.length}

          </span>

        </h2>


        <div className="table-wrapper">

          <table>

            <thead>

              <tr>

                <th>#</th>
                <th>Source</th>
                <th>Destination</th>
                <th>ML Prediction</th>
                <th>Final Decision</th>
                <th>Risk</th>

              </tr>

            </thead>


            <tbody>

              {threats.map(
                (threat, index) => (

                  <tr key={index}>

                    <td>
                      {index + 1}
                    </td>

                    <td>

                      {threat.source_ip}

                      {threat.source_port
                        ? `:${threat.source_port}`
                        : ""
                      }

                    </td>

                    <td>

                      {threat.destination_ip}

                      {threat.destination_port
                        ? `:${threat.destination_port}`
                        : ""
                      }

                    </td>

                    <td>

                      {threat.ml_prediction ||
                        "N/A"}

                    </td>

                    <td>

                      <span className="threat-badge">

                        {threat.final_decision ||
                          "Unknown"}

                      </span>

                    </td>

                    <td>

                      <span className="critical-badge">

                        {threat.risk ||
                          "Unknown"}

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


export default ThreatDetection;