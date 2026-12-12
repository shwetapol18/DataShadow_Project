
import { useState } from "react";
import "./App.css";

const API_URL = "http://localhost:5000";

const CUSTOM_TYPES = [
  "image/jpeg",
  "image/png",
  "image/webp",
  
  "application/pdf",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
];

const PRIVACY_OPTIONS = [
  { value: "email", label: "Email Addresses" },
  { value: "phone", label: "Phone Numbers" },
  { value: "identifier", label: "12-Digit Identifiers" },
];

function App() {
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [protecting, setProtecting] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [sharingMode, setSharingMode] = useState("recruiter");
  const [selectedItems, setSelectedItems] = useState([]);

  const isCustomSupported =
    file && CUSTOM_TYPES.includes(file.type);

  const canDownload =
    sharingMode === "recruiter" ||
    (sharingMode === "social" && !!file) ||
    (sharingMode === "custom" &&
      isCustomSupported &&
      selectedItems.length > 0);

  const handleFileChange = (event) => {
    const selectedFile = event.target.files?.[0];

    if (!selectedFile) return;

    setFile(selectedFile);
    setResult(null);
    setError("");
    setMessage("");
    setSelectedItems([]);
  };

  const handleModeChange = (mode) => {
    setSharingMode(mode);
    setSelectedItems([]);
    setError("");
    setMessage("");
  };

  const toggleSelection = (value) => {
    setSelectedItems((previous) =>
      previous.includes(value)
        ? previous.filter((item) => item !== value)
        : [...previous, value]
    );
    setError("");
    setMessage("");
  };

  const handleScan = async () => {
    if (!file) {
      setError("Please select a file first.");
      return;
    }

    setLoading(true);
    setError("");
    setMessage("");
    setResult(null);

    try {
      const formData = new FormData();
      formData.append("file", file);

      const response = await fetch(`${API_URL}/api/scan`, {
        method: "POST",
        body: formData,
      });

      const data = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || "File scanning failed.");
      }

      setResult(data.result);
      setMessage("File scanned successfully.");
    } catch (err) {
      setError(err.message || "Unable to scan file.");
    } finally {
      setLoading(false);
    }
  };

  const handleProtect = async () => {
    if (!file) {
      setError("Please select a file first.");
      return;
    }

    if (
      sharingMode === "custom" &&
      (!isCustomSupported || selectedItems.length === 0)
    ) {
      setError("Choose a supported file and at least one privacy option.");
      return;
    }

    setProtecting(true);
    setError("");
    setMessage("");

    try {
      const formData = new FormData();
      formData.append("file", file);
      formData.append("mode", sharingMode);

      if (sharingMode === "custom") {
        formData.append("selectedItems", JSON.stringify(selectedItems));
      }

      const response = await fetch(`${API_URL}/api/protect`, {
        method: "POST",
        body: formData,
      });

      if (!response.ok) {
        let errorMessage = "File protection failed.";

        try {
          const data = await response.json();
          errorMessage = data.message || errorMessage;
        } catch {
          // Use default error message.
        }

        throw new Error(errorMessage);
      }

      const blob = await response.blob();
      const contentDisposition =
        response.headers.get("Content-Disposition");

      let downloadName = "protected-file";

      if (contentDisposition) {
        const match = contentDisposition.match(/filename="?([^"]+)"?/);
        if (match) downloadName = match[1];
      }

      const downloadUrl = window.URL.createObjectURL(blob);
      const link = document.createElement("a");

      link.href = downloadUrl;
      link.download = downloadName;
      document.body.appendChild(link);
      link.click();
      link.remove();

      window.URL.revokeObjectURL(downloadUrl);

      setMessage(
        response.headers.get("X-Protection-Message") ||
          "Protected file downloaded successfully."
      );
    } catch (err) {
      setError(err.message || "Unable to protect this file.");
    } finally {
      setProtecting(false);
    }
  };

  const handleReset = () => {
    setFile(null);
    setResult(null);
    setError("");
    setMessage("");
    setSelectedItems([]);
    setSharingMode("recruiter");

    const input = document.getElementById("file-upload");
    if (input) input.value = "";
  };

  const findings = result?.findings || [];
  const metadata = result?.metadata || {};

  return (
    <div className="app">
      <nav className="navbar">
        <div className="brand">
          <div className="brand-icon">DS</div>
          <span>Data<span>Shadow</span></span>
        </div>

        <div className="nav-status">
          <span className="status-dot"></span>
          PRIVACY SCANNER
        </div>
      </nav>

      <main className="main">
        <section className="hero">
          <div className="eyebrow">YOUR DIGITAL PRIVACY MATTERS</div>
          <h1>
            Protect Your <span>Digital Privacy</span>
          </h1>
          <p>
            Scan your files, identify sensitive information,
            and protect your data before sharing.
          </p>
        </section>

        <section className="scanner">
          <div className="scanner-heading">
            <div>
              <h2>File Privacy Scanner</h2>
              <p>Upload a file to discover privacy risks.</p>
            </div>
          </div>

          <label htmlFor="file-upload" className="upload-area">
            <input
              id="file-upload"
              className="file-input"
              type="file"
              accept=".jpg,.jpeg,.png,.webp,.pdf,.docx"
              onChange={handleFileChange}
            />

            {file ? (
              <>
                <strong>{file.name}</strong>
                <span>{(file.size / 1024).toFixed(2)} KB</span>
                <small>Click to choose another file</small>
              </>
            ) : (
              <>
                <strong>Click to Upload Your File</strong>
                <span>Choose JPG, PNG, WEBP, PDF or DOCX</span>
                <small>Click here to browse your files</small>
              </>
            )}
          </label>

          <button
            className="scan-button"
            onClick={handleScan}
            disabled={!file || loading}
          >
            {loading ? "Scanning..." : "Scan File"}
          </button>
        </section>

        {error && <div className="error-message">{error}</div>}
        {message && <div className="success-message">{message}</div>}

        {result && (
          <section className="results">
            <div className="results-heading">
              <div>
                <div className="eyebrow">SCAN COMPLETED</div>
                <h2>Scan Results</h2>
              </div>
            </div>

            <div className="score-card">
              <div>
                <span className="muted">Exposure Score</span>
                <div className="score">
                  {result.score ?? 0}<small>/100</small>
                </div>
              </div>

              <div>
                <span className="muted">Risk Level</span>
                <h2>{result.riskLevel || "Unknown"}</h2>
              </div>

              <div>
                <span className="muted">Findings</span>
                <div className="score">{findings.length}</div>
              </div>
            </div>

            <h3>Detected Privacy Risks</h3>

            {findings.length > 0 ? (
              findings.map((finding, index) => (
                <div className="finding" key={index}>
                  <div className="finding-icon">●</div>

                  <div className="finding-content">
                    <strong>{finding.category || "Privacy Finding"}</strong>
                    <p>
                      {finding.recommendation ||
                        `Detected ${finding.count ?? 1} occurrence(s).`}
                    </p>
                    {finding.count !== undefined && (
                      <small>Count: {finding.count}</small>
                    )}
                  </div>

                  <span
                    className={`severity ${(finding.severity || "low").toLowerCase()}`}
                  >
                    {finding.severity || "Low"}
                  </span>
                </div>
              ))
            ) : (
              <p>No privacy risks detected.</p>
            )}

            <h3>File Information</h3>

            <div className="metadata">
              {[
                ["File Name", result.fileName || file?.name],
                ["File Size", metadata.fileSize ?? file?.size],
                ["File Type", metadata.mimeType || file?.type],
                [
                  "Extracted Text",
                  `${metadata.extractedTextLength ?? "N/A"} characters`,
                ],
                [
                  "OCR Used",
                  metadata.ocrUsed === undefined
                    ? "N/A"
                    : metadata.ocrUsed
                    ? "Yes"
                    : "No",
                ],
              ].map(([label, value]) => (
                <div className="metadata-item" key={label}>
                  <span>{label}</span>
                  <strong>{String(value ?? "N/A")}</strong>
                </div>
              ))}
            </div>
          </section>
        )}

        <section className="sharing-section">
          <div className="section-heading">
            <h2>Choose Your Sharing Mode</h2>
            <p>Select how you want to protect your file.</p>
          </div>

          <div className="sharing-modes">
            <label className="mode-option">
              <input
                type="radio"
                name="sharingMode"
                checked={sharingMode === "recruiter"}
                onChange={() => handleModeChange("recruiter")}
              />
              <span>
                <strong>Recruiter / Professional</strong>
                <small>
                  Remove hidden metadata while preserving visible details.
                </small>
              </span>
            </label>

            <label className="mode-option">
              <input
                type="radio"
                name="sharingMode"
                checked={sharingMode === "social"}
                onChange={() => handleModeChange("social")}
              />
              <span>
                <strong>Social Media</strong>
                <small>
                  Automatically remove hidden metadata and redact detected
                  emails, phone numbers and 12-digit identifiers.
                </small>
              </span>
            </label>

            <label className="mode-option">
              <input
                type="radio"
                name="sharingMode"
                checked={sharingMode === "custom"}
                onChange={() => handleModeChange("custom")}
              />
              <span>
                <strong>Custom Privacy</strong>
                <small>
                  Select exactly which information you want to redact.
                  Supported: JPG, PNG, WEBP and DOCX.
                </small>
              </span>
            </label>
          </div>

          {sharingMode === "custom" && (
            <div className="custom-options">
              <h3>Select Information to Redact</h3>

              {PRIVACY_OPTIONS.map((option) => (
                <label key={option.value}>
                  <input
                    type="checkbox"
                    checked={selectedItems.includes(option.value)}
                    onChange={() => toggleSelection(option.value)}
                  />
                  {option.label}
                </label>
              ))}

              {!file && <small>Please upload a file first.</small>}

              {file && !isCustomSupported && (
                <small>
                  Custom Privacy is not available for this file type.
                </small>
              )}

              {isCustomSupported && selectedItems.length === 0 && (
                <small>
                  Select at least one category to enable download.
                </small>
              )}
            </div>
          )}

          {sharingMode === "recruiter" && (
            <div className="mode-information">
              Hidden metadata will be cleaned. Visible document content
              will remain unchanged.
            </div>
          )}

          {sharingMode === "social" && (
            <div className="mode-information">
              All supported personal information categories are selected
              automatically. Hidden metadata is also removed.
            </div>
          )}

          <button
            className="scan-button"
            onClick={handleProtect}
            disabled={!canDownload || protecting}
          >
            {protecting
              ? "Preparing File..."
              : sharingMode === "recruiter"
              ? "Download Metadata-Cleaned Copy"
              : sharingMode === "custom"
              ? "Download Custom Redacted File"
              : "Download Social Media Safe Copy"}
          </button>
        </section>

        <button className="reset-button" onClick={handleReset}>
          Scan Another File
        </button>
      </main>

      <footer>
        DataShadow — Protecting Your Digital Privacy
      </footer>
    </div>
  );
}

export default App;
