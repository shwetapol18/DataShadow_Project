
import exifr from "exifr";
import pdf from "pdf-parse/lib/pdf-parse.js";
import mammoth from "mammoth";
import { createWorker } from "tesseract.js";
import { pdf as renderPdf } from "pdf-to-img";

const MAX_OCR_PAGES = 10;

const patterns = [
  {
    type: "Email Address",
    regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
    severity: "medium"
  },
  {
    type: "Indian Phone Number",
    regex: /(?<!\d)(?:\+?91[\s-]*)?[6-9](?:[\s-]*\d){9}(?!\d)/g,
    severity: "medium"
  },
  {
    type: "Possible 12-Digit Identifier",
    regex: /(?<!\d)\d(?:[\s-]?\d){11}(?!\d)/g,
    severity: "high"
  }
];

function detectPII(text) {
  const findings = [];
  const phoneRegex = new RegExp(
    patterns[1].regex.source,
    patterns[1].regex.flags
  );

  const phoneMatches = [...text.matchAll(phoneRegex)];

  for (const pattern of patterns) {
    const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
    let matches = [...text.matchAll(regex)];

    // Avoid counting phone numbers as 12-digit identifiers.
    if (pattern.type === "Possible 12-Digit Identifier") {
      matches = matches.filter(idMatch => {
        const idStart = idMatch.index;
        const idEnd = idStart + idMatch[0].length;

        return !phoneMatches.some(phoneMatch => {
          const phoneStart = phoneMatch.index;
          const phoneEnd = phoneStart + phoneMatch[0].length;

          return idStart < phoneEnd && phoneStart < idEnd;
        });
      });
    }

    if (matches.length > 0) {
      findings.push({
        category: pattern.type,
        severity: pattern.severity,
        count: matches.length,
        evidence: `${matches.length} potential match(es) detected`,
        recommendation: "Review and redact before sharing."
      });
    }
  }

  return findings;
}

async function recognizeText(buffer) {
  const worker = await createWorker("eng");

  try {
    const result = await worker.recognize(buffer);
    return result.data.text || "";
  } finally {
    await worker.terminate();
  }
}

export async function scanFile(file) {
  const findings = [];
  const metadata = {};
  let extractedText = "";

  const { buffer, mimetype, originalname, size } = file;

  // IMAGE ANALYSIS
  if (mimetype.startsWith("image/")) {
    const data = await exifr.parse(buffer, {
      gps: true,
      exif: true,
      iptc: true,
      xmp: true
    });

    if (data) {
      for (const [key, value] of Object.entries(data)) {
        if (key === "latitude" || key === "longitude") continue;

        if (value !== undefined && value !== null) {
          metadata[key] = value instanceof Date
            ? value.toISOString()
            : typeof value === "object"
              ? JSON.stringify(value)
              : String(value);
        }
      }

      if (data.latitude != null && data.longitude != null) {
        findings.push({
          category: "GPS Location",
          severity: "high",
          evidence: "GPS coordinates are present in image metadata.",
          recommendation: "Remove GPS metadata before sharing."
        });
      }

      if (data.Make || data.Model) {
        findings.push({
          category: "Device Information",
          severity: "low",
          evidence: `Device: ${data.Make || "Unknown"} ${data.Model || ""}`,
          recommendation: "Remove camera/device metadata if unnecessary."
        });
      }
    }

    extractedText = await recognizeText(buffer);

    metadata.ocrUsed = true;
    metadata.ocrStatus = extractedText.trim()
      ? "Text extracted successfully"
      : "No readable text detected";
    metadata.ocrPagesProcessed = 1;
    metadata.ocrCharacterCount = extractedText.trim().length;
  }

  // PDF ANALYSIS
  else if (mimetype === "application/pdf") {
    const result = await pdf(buffer);

    extractedText = result.text || "";
    metadata.pageCount = result.numpages;

    if (result.info) {
      for (const [key, value] of Object.entries(result.info)) {
        if (value) metadata[key] = String(value);
      }

      if (result.info.Author) {
        findings.push({
          category: "Author Information",
          severity: "medium",
          evidence: "Document author information is present.",
          recommendation: "Remove author information if it is not needed."
        });
      }

      if (result.info.Creator || result.info.Producer) {
        findings.push({
          category: "Software Information",
          severity: "low",
          evidence: "PDF creation software information is present.",
          recommendation: "Review document metadata."
        });
      }
    }

    if (extractedText.trim().length < 50) {
      const dataUrl = `data:application/pdf;base64,${buffer.toString("base64")}`;
      const document = await renderPdf(dataUrl, { scale: 2 });
      const worker = await createWorker("eng");

      let ocrText = "";
      let processedPages = 0;

      try {
        for await (const pageImage of document) {
          if (processedPages >= MAX_OCR_PAGES) break;

          const pageResult = await worker.recognize(pageImage);
          ocrText += "\n" + (pageResult.data.text || "");
          processedPages++;
        }
      } finally {
        await worker.terminate();
        await document.destroy();
      }

      if (ocrText.trim()) {
        extractedText = ocrText;
      }

      metadata.ocrUsed = true;
      metadata.ocrStatus = extractedText.trim()
        ? "OCR processing completed"
        : "No readable text detected";
      metadata.ocrPagesProcessed = processedPages;
      metadata.ocrCharacterCount = extractedText.trim().length;
      metadata.ocrPageLimit = MAX_OCR_PAGES;
    } else {
      metadata.ocrUsed = false;
      metadata.textExtractionMethod = "PDF text extraction";
      metadata.ocrCharacterCount = extractedText.trim().length;
    }
  }

  // DOCX ANALYSIS
  else if (
    mimetype ===
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
  ) {
    const result = await mammoth.extractRawText({ buffer });

    extractedText = result.value || "";

    metadata.documentType = "Microsoft Word document";
    metadata.textExtractionMethod = "DOCX text extraction";
    metadata.extractedCharacterCount = extractedText.trim().length;
  }

  else {
    throw new Error("Unsupported file type.");
  }

  // PERSONAL INFORMATION DETECTION
console.log("DATASHADOW OCR TEXT:", JSON.stringify(extractedText));

const piiFindings = detectPII(extractedText);
  findings.push(...piiFindings);

  // FILE INFORMATION
  metadata.fileName = originalname;
  metadata.fileSize = size;
  metadata.fileType = mimetype;

  // RISK SCORE
  const severityPoints = {
    high: 25,
    medium: 15,
    low: 5
  };

  const score = Math.min(
    100,
    findings.reduce(
      (total, item) =>
        total + (severityPoints[item.severity] || 0),
      0
    )
  );

  return {
    fileName: originalname,
    fileSize: size,
    score,
    riskLevel:
      score >= 50 ? "High" :
      score >= 20 ? "Medium" : "Low",
    findings,
    metadata
  };
}
