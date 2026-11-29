import {
  useEffect,
  useState
} from "react";

import {

  FileText,
  CheckCircle,
  XCircle,
  Database

} from "lucide-react";


const API =
  "http://127.0.0.1:8000";


function SystemLogs() {

  const [data, setData] =
    useState(null);


  const loadLogs = () => {

    fetch(
      `${API}/api/system-logs`
    )

      .then(
        response =>
          response.json()
      )

      .then(
        result =>
          setData(result)
      )

      .catch(
        error =>
          console.error(error)
      );

  };


  useEffect(() => {

    loadLogs();

  }, []);


  return (

    <div className="page">

      <div className="page-header">

        <div>

          <h1>
            System Logs
          </h1>

          <p>
            AI Cyber Threat Detection system status
          </p>

        </div>

      </div>


      <div className="system-health">

        <Database size={30} />

        <div>

          <h2>

            {data?.status ||
              "CHECKING SYSTEM..."}

          </h2>

          <p>

            Log Directory:

            {" "}

            {data?.log_directory ||
              "Loading..."}

          </p>

        </div>

      </div>


      <div className="dashboard-card">

        <h2 className="section-title">

          <FileText size={22} />

          Detection Pipeline Files

        </h2>


        <div className="table-wrapper">

          <table>

            <thead>

              <tr>

                <th>File</th>
                <th>Status</th>
                <th>Size</th>
                <th>Last Modified</th>

              </tr>

            </thead>


            <tbody>

              {data?.files?.map(
                (file, index) => (

                  <tr key={index}>

                    <td>
                      {file.file}
                    </td>

                    <td>

                      {file.exists ? (

                        <span className="success-status">

                          <CheckCircle size={16} />

                          Available

                        </span>

                      ) : (

                        <span className="error-status">

                          <XCircle size={16} />

                          Missing

                        </span>

                      )}

                    </td>

                    <td>

                      {file.size_bytes} bytes

                    </td>

                    <td>

                      {file.modified}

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


export default SystemLogs;