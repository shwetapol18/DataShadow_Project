
import express from "express";
import cors from "cors";
import multer from "multer";
import sharp from "sharp";
import { PDFDocument, PDFName } from "pdf-lib";
import AdmZip from "adm-zip";
import path from "path";
import { createWorker } from "tesseract.js";
import { pdf as renderPdf } from "pdf-to-img";

const app = express();
const PORT = 5000;

app.use(cors());
app.use(express.json());

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 },
});

const ALLOWED_TYPES = [
  "image/jpeg",
  "image/png",
  "image/webp",
  "application/pdf",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
];

const VALID_ITEMS = ["email", "phone", "identifier"];
const SOCIAL_ITEMS = ["email", "phone", "identifier"];

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    message: "Backend server is running successfully!",
  });
});

// -------------------- PII DETECTION --------------------

function getSensitiveMatches(text, selectedItems) {
  const patterns = [];

  if (selectedItems.includes("email")) {
    patterns.push({
      type: "email",
      regex: /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi,
    });
  }

  if (selectedItems.includes("phone")) {
    patterns.push({
      type: "phone",
      regex: /(?:\+?91[\s().-]*)?[6-9]\d{4}[\s.-]?\d{5}/g,
    });
  }

  if (selectedItems.includes("identifier")) {
    patterns.push({
      type: "identifier",
      regex: /(?<!\d)(?:\d[\s-]?){11}\d(?!\d)/g,
    });
  }

  const matches = [];

  for (const item of patterns) {
    item.regex.lastIndex = 0;
    let match;

    while ((match = item.regex.exec(text)) !== null) {
      matches.push({
        start: match.index,
        end: match.index + match[0].length,
        type: item.type,
      });

      if (match[0].length === 0) {
        item.regex.lastIndex++;
      }
    }
  }

  matches.sort(
    (a, b) =>
      a.start - b.start ||
      (b.end - b.start) - (a.end - a.start)
  );

  const filtered = [];

  for (const match of matches) {
    const overlaps = filtered.some(
      (existing) =>
        match.start < existing.end &&
        match.end > existing.start
    );

    if (!overlaps) filtered.push(match);
  }

  return filtered;
}

// -------------------- IMAGE REDACTION --------------------

async function redactImage(
  buffer,
  selectedItems,
  allowNoMatches = false
) {
  const normalizedBuffer = await sharp(buffer)
    .rotate()
    .toBuffer();

  const metadata = await sharp(normalizedBuffer).metadata();

  if (!metadata.width || !metadata.height) {
    throw new Error("Could not read image dimensions.");
  }

  const worker = await createWorker("eng");

  try {
    const result = await worker.recognize(normalizedBuffer);

    const words = (result.data.words || []).filter(
      (word) =>
        word.text &&
        word.bbox &&
        word.confidence >= 25
    );

    if (words.length === 0) {
      throw new Error(
        "Text could not be reliably read in this image. Protection was stopped to avoid leaving personal information exposed."
      );
    }

    let combinedText = "";
    const wordPositions = [];

    for (const word of words) {
      const start = combinedText.length;
      combinedText += word.text;

      wordPositions.push({
        start,
        end: combinedText.length,
        bbox: word.bbox,
      });

      combinedText += " ";
    }

    const matches = getSensitiveMatches(
      combinedText,
      selectedItems
    );

    if (matches.length === 0 && !allowNoMatches) {
      throw new Error(
        "No selected information was detected in this image."
      );
    }

    const boxes = [];

    for (const match of matches) {
      for (const word of wordPositions) {
        if (
          match.start < word.end &&
          match.end > word.start
        ) {
          boxes.push(word.bbox);
        }
      }
    }

    const uniqueBoxes = Array.from(
      new Map(
        boxes.map((box) => [
          `${box.x0}-${box.y0}-${box.x1}-${box.y1}`,
          box,
        ])
      ).values()
    );

    const rectangles = uniqueBoxes
      .map((box) => {
        const x = Math.max(0, box.x0 - 3);
        const y = Math.max(0, box.y0 - 3);
        const width = Math.max(1, box.x1 - box.x0 + 6);
        const height = Math.max(1, box.y1 - box.y0 + 6);

        return `<rect x="${x}" y="${y}" width="${width}" height="${height}" fill="black"/>`;
      })
      .join("");

    const svg = `
      <svg width="${metadata.width}" height="${metadata.height}"
           xmlns="http://www.w3.org/2000/svg">
        ${rectangles}
      </svg>
    `;

    const outputBuffer = await sharp(normalizedBuffer)
      .composite([
        {
          input: Buffer.from(svg),
          top: 0,
          left: 0,
        },
      ])
      .toFormat(
        metadata.format === "png"
          ? "png"
          : metadata.format === "webp"
          ? "webp"
          : "jpeg"
      )
      .toBuffer();

    return {
      buffer: outputBuffer,
      redactedCount: matches.length,
    };
  } finally {
    await worker.terminate();
  }
}

// -------------------- DOCX REDACTION --------------------

function decodeXml(text) {
  return text
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function encodeXml(text) {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function redactParagraph(paragraph, selectedItems) {
  const textNodeRegex = /<w:t\b[^>]*>[\s\S]*?<\/w:t>/g;
  const nodes = [];

  let match;
  let combinedText = "";

  while ((match = textNodeRegex.exec(paragraph)) !== null) {
    const fullTag = match[0];
    const openingTag = fullTag.match(/^<w:t\b[^>]*>/)?.[0];

    if (!openingTag) continue;

    const rawText = fullTag.slice(
      openingTag.length,
      fullTag.length - "</w:t>".length
    );

    const decodedText = decodeXml(rawText);
    const start = combinedText.length;

    combinedText += decodedText;

    nodes.push({
      start,
      end: combinedText.length,
      text: decodedText,
      openingTag,
    });
  }

  if (nodes.length === 0) {
    return { paragraph, count: 0 };
  }

  const matches = getSensitiveMatches(
    combinedText,
    selectedItems
  );

  if (matches.length === 0) {
    return { paragraph, count: 0 };
  }

  const replacements = nodes.map((node) => node.text);

  for (const sensitiveMatch of matches) {
    let placeholderInserted = false;

    for (let i = 0; i < nodes.length; i++) {
      const node = nodes[i];

      const overlapStart = Math.max(
        sensitiveMatch.start,
        node.start
      );

      const overlapEnd = Math.min(
        sensitiveMatch.end,
        node.end
      );

      if (overlapStart >= overlapEnd) continue;

      const localStart = overlapStart - node.start;
      const localEnd = overlapEnd - node.start;

      const replacement = placeholderInserted
        ? ""
        : "[REDACTED]";

      replacements[i] =
        replacements[i].slice(0, localStart) +
        replacement +
        replacements[i].slice(localEnd);

      placeholderInserted = true;
    }
  }

  let nodeIndex = 0;

  const updatedParagraph = paragraph.replace(
    textNodeRegex,
    (fullTag) => {
      const node = nodes[nodeIndex];
      const replacementText = replacements[nodeIndex];

      nodeIndex++;

      if (!node) return fullTag;

      return (
        node.openingTag +
        encodeXml(replacementText) +
        "</w:t>"
      );
    }
  );

  return {
    paragraph: updatedParagraph,
    count: matches.length,
  };
}

function redactDocx(
  buffer,
  selectedItems,
  allowNoMatches = false
) {
  const zip = new AdmZip(buffer);
  const entries = zip.getEntries();

  let totalRedactions = 0;

  const relevantWordXml =
    /^word\/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$/i;

  for (const entry of entries) {
    if (!relevantWordXml.test(entry.entryName)) continue;

    const xml = entry.getData().toString("utf8");

    const updatedXml = xml.replace(
      /<w:p(?:\s[^>]*)?>[\s\S]*?<\/w:p>/g,
      (paragraph) => {
        const result = redactParagraph(
          paragraph,
          selectedItems
        );

        totalRedactions += result.count;
        return result.paragraph;
      }
    );

    zip.updateFile(
      entry.entryName,
      Buffer.from(updatedXml, "utf8")
    );
  }

  if (totalRedactions === 0 && !allowNoMatches) {
    throw new Error(
      "No selected information was detected in this DOCX document."
    );
  }

  return {
    buffer: zip.toBuffer(),
    redactedCount: totalRedactions,
  };
}

// -------------------- RECRUITER METADATA CLEANUP --------------------

async function cleanImageMetadata(buffer, mimeType) {
  const image = sharp(buffer).rotate();

  if (mimeType === "image/png") return image.png().toBuffer();
  if (mimeType === "image/webp") return image.webp().toBuffer();

  return image.jpeg().toBuffer();
}

async function cleanPdfMetadata(buffer) {
  const pdfDoc = await PDFDocument.load(buffer);

  pdfDoc.setTitle("");
  pdfDoc.setAuthor("");
  pdfDoc.setSubject("");
  pdfDoc.setKeywords([]);
  pdfDoc.setCreator("");
  pdfDoc.setProducer("");
  pdfDoc.setCreationDate(new Date(0));
  pdfDoc.setModificationDate(new Date(0));

  pdfDoc.catalog.delete(PDFName.of("Metadata"));

  return Buffer.from(await pdfDoc.save());
}

function cleanDocxMetadata(buffer) {
  const zip = new AdmZip(buffer);
  const coreEntry = zip.getEntry("docProps/core.xml");

  if (coreEntry) {
    let xml = coreEntry.getData().toString("utf8");

    const properties = [
      "dc:creator",
      "cp:lastModifiedBy",
      "dc:title",
      "dc:subject",
      "dc:description",
      "cp:keywords",
      "cp:category",
    ];

    for (const property of properties) {
      const escaped = property.replace(":", "\\:");

      const regex = new RegExp(
        `<${escaped}(?:\\s[^>]*)?>[\\s\\S]*?<\\/${escaped}>`,
        "g"
      );

      xml = xml.replace(regex, `<${property}></${property}>`);
    }

    zip.updateFile(
      "docProps/core.xml",
      Buffer.from(xml, "utf8")
    );
  }

  zip.deleteFile("docProps/app.xml");
  zip.deleteFile("docProps/custom.xml");

  return zip.toBuffer();
}

// -------------------- PDF OCR LINE HELPERS --------------------

function getPdfOcrLines(data) {
  // Prefer the direct lines returned by Tesseract.
  if (Array.isArray(data.lines) && data.lines.length > 0) {
    return data.lines.filter(
      (line) => line.text && line.bbox
    );
  }

  // Some Tesseract results expose lines inside blocks.
  const blockLines = [];

  for (const block of data.blocks || []) {
    for (const paragraph of block.paragraphs || []) {
      for (const line of paragraph.lines || []) {
        if (line.text && line.bbox) {
          blockLines.push(line);
        }
      }
    }
  }

  if (blockLines.length > 0) {
    return blockLines;
  }

  // Last fallback: group word boxes into visual lines.
  const words = (data.words || []).filter(
    (word) => word.text && word.bbox
  );

  if (words.length === 0) {
    return [];
  }

  const sortedWords = [...words].sort((a, b) => {
    const ay = (a.bbox.y0 + a.bbox.y1) / 2;
    const by = (b.bbox.y0 + b.bbox.y1) / 2;

    return ay - by || a.bbox.x0 - b.bbox.x0;
  });

  const groupedLines = [];

  for (const word of sortedWords) {
    const centerY = (word.bbox.y0 + word.bbox.y1) / 2;
    const wordHeight = word.bbox.y1 - word.bbox.y0;

    let targetLine = groupedLines.find((line) => {
      const difference = Math.abs(line.centerY - centerY);
      const tolerance = Math.max(
        8,
        Math.min(line.averageHeight, wordHeight) * 0.6
      );

      return difference <= tolerance;
    });

    if (!targetLine) {
      targetLine = {
        words: [],
        centerY,
        averageHeight: wordHeight,
      };

      groupedLines.push(targetLine);
    }

    targetLine.words.push(word);
    targetLine.centerY =
      targetLine.words.reduce(
        (sum, item) =>
          sum + (item.bbox.y0 + item.bbox.y1) / 2,
        0
      ) / targetLine.words.length;

    targetLine.averageHeight =
      targetLine.words.reduce(
        (sum, item) =>
          sum + (item.bbox.y1 - item.bbox.y0),
        0
      ) / targetLine.words.length;
  }

  return groupedLines.map((line) => {
    const lineWords = line.words.sort(
      (a, b) => a.bbox.x0 - b.bbox.x0
    );

    return {
      text: lineWords.map((word) => word.text).join(" "),
      bbox: {
        x0: Math.min(...lineWords.map((word) => word.bbox.x0)),
        y0: Math.min(...lineWords.map((word) => word.bbox.y0)),
        x1: Math.max(...lineWords.map((word) => word.bbox.x1)),
        y1: Math.max(...lineWords.map((word) => word.bbox.y1)),
      },
    };
  });
}

// -------------------- PDF PAGE REDACTION --------------------

async function redactPdfPage(
  buffer,
  selectedItems,
  allowNoMatches = false
) {
  const normalizedBuffer = await sharp(Buffer.from(buffer))
    .png()
    .toBuffer();

  const metadata = await sharp(normalizedBuffer).metadata();

  if (!metadata.width || !metadata.height) {
    throw new Error("Could not read the rendered PDF page.");
  }

  const worker = await createWorker("eng");

  try {
    const result = await worker.recognize(normalizedBuffer);
    const lines = getPdfOcrLines(result.data);

    if (lines.length === 0) {
      throw new Error(
        "PDF OCR could not locate text positions. Protection was stopped to avoid exposing personal information."
      );
    }

    const boxes = [];
    let redactedCount = 0;

    for (const line of lines) {
      // Remove OCR-added spaces around punctuation so split emails
      // such as "alex. morgan@example.com" can still be detected.
      const normalizedText = line.text
        .replace(/\s+([.@])/g, "$1")
        .replace(/([.@])\s+/g, "$1");

      const matches = getSensitiveMatches(
        normalizedText,
        selectedItems
      );

      if (matches.length > 0) {
        // Cover the complete line for safer PDF redaction.
        boxes.push(line.bbox);
        redactedCount += matches.length;
      }
    }

    if (redactedCount === 0 && !allowNoMatches) {
      throw new Error(
        "No selected information was detected in this PDF."
      );
    }

    const uniqueBoxes = Array.from(
      new Map(
        boxes.map((box) => [
          `${box.x0}-${box.y0}-${box.x1}-${box.y1}`,
          box,
        ])
      ).values()
    );

    const rectangles = uniqueBoxes
      .map((box) => {
        const x = Math.max(0, box.x0 - 5);
        const y = Math.max(0, box.y0 - 5);
        const width = Math.min(
          metadata.width - x,
          box.x1 - box.x0 + 10
        );
        const height = Math.min(
          metadata.height - y,
          box.y1 - box.y0 + 10
        );

        return `<rect x="${x}" y="${y}" width="${width}" height="${height}" fill="black"/>`;
      })
      .join("");

    const svg = `
      <svg width="${metadata.width}" height="${metadata.height}"
           xmlns="http://www.w3.org/2000/svg">
        ${rectangles}
      </svg>
    `;

    const outputBuffer = await sharp(normalizedBuffer)
      .composite([
        {
          input: Buffer.from(svg),
          top: 0,
          left: 0,
        },
      ])
      .png()
      .toBuffer();

    return {
      buffer: outputBuffer,
      redactedCount,
    };
  } finally {
    await worker.terminate();
  }
}

// -------------------- PDF PROTECTION --------------------

async function protectPdf(
  buffer,
  selectedItems,
  allowNoMatches = false
) {
  const sourcePdf = await renderPdf(buffer, { scale: 3 });
  const outputPdf = await PDFDocument.create();

  outputPdf.setTitle("");
  outputPdf.setAuthor("");
  outputPdf.setSubject("");
  outputPdf.setKeywords([]);
  outputPdf.setCreator("");
  outputPdf.setProducer("");
  outputPdf.setCreationDate(new Date(0));
  outputPdf.setModificationDate(new Date(0));

  let pageCount = 0;
  let redactedCount = 0;

  for await (const pageImage of sourcePdf) {
    const result = await redactPdfPage(
      pageImage,
      selectedItems,
      allowNoMatches
    );

    const image = await outputPdf.embedPng(result.buffer);

    const pageWidth = image.width / 3;
    const pageHeight = image.height / 3;

    const page = outputPdf.addPage([
      pageWidth,
      pageHeight,
    ]);

    page.drawImage(image, {
      x: 0,
      y: 0,
      width: pageWidth,
      height: pageHeight,
    });

    redactedCount += result.redactedCount;
    pageCount++;
  }

  if (pageCount === 0) {
    throw new Error("No readable PDF pages were found.");
  }

  if (!allowNoMatches && redactedCount === 0) {
    throw new Error(
      "No selected information was detected in this PDF."
    );
  }

  return {
    buffer: Buffer.from(await outputPdf.save()),
    redactedCount,
  };
}

// -------------------- SOCIAL MEDIA PROTECTION --------------------

async function protectSocialPdf(buffer) {
  return protectPdf(buffer, SOCIAL_ITEMS, true);
}

async function protectSocialFile(file) {
  const mimeType = file.mimetype;

  if (
    mimeType === "image/jpeg" ||
    mimeType === "image/png" ||
    mimeType === "image/webp"
  ) {
    const result = await redactImage(
      file.buffer,
      SOCIAL_ITEMS,
      true
    );

    return {
      buffer: result.buffer,
      redactedCount: result.redactedCount,
    };
  }

  if (mimeType === "application/pdf") {
    return protectSocialPdf(file.buffer);
  }

  if (
    mimeType ===
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
  ) {
    const metadataCleaned = cleanDocxMetadata(file.buffer);

    return redactDocx(
      metadataCleaned,
      SOCIAL_ITEMS,
      true
    );
  }

  throw new Error("This file type is not supported.");
}

// -------------------- FILE SCAN --------------------

app.post("/api/scan", upload.single("file"), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({
        success: false,
        message: "Please upload a file first.",
      });
    }

    if (!ALLOWED_TYPES.includes(req.file.mimetype)) {
      return res.status(400).json({
        success: false,
        message: "This file type is not supported.",
      });
    }

    const { scanFile } = await import("./scanner.js");
    const result = await scanFile(req.file);

    res.json({
      success: true,
      result,
    });
  } catch (error) {
    console.error("Scan error:", error);

    res.status(500).json({
      success: false,
      message: error.message || "File scanning failed.",
    });
  }
});

// -------------------- FILE PROTECTION --------------------

app.post(
  "/api/protect",
  upload.single("file"),
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).json({
          success: false,
          message: "Please upload a file first.",
        });
      }

      if (!ALLOWED_TYPES.includes(req.file.mimetype)) {
        return res.status(400).json({
          success: false,
          message: "This file type is not supported.",
        });
      }

      const mode = req.body.mode || "recruiter";
      const mimeType = req.file.mimetype;

      let outputBuffer;
      let suffix;
      let protectionMessage;

      // SOCIAL MEDIA MODE.
      if (mode === "social") {
        const result = await protectSocialFile(req.file);

        outputBuffer = result.buffer;
        suffix = "social-media-protected";

        protectionMessage =
          `Social Media protection completed. ${result.redactedCount} personal information match(es) were redacted and hidden metadata was removed.`;
      }

      // CUSTOM PRIVACY MODE.
      else if (mode === "custom") {
        let selectedItems = [];

        try {
          selectedItems = JSON.parse(
            req.body.selectedItems || "[]"
          );
        } catch {
          return res.status(400).json({
            success: false,
            message: "Invalid privacy selections.",
          });
        }

        if (
          !Array.isArray(selectedItems) ||
          selectedItems.length === 0 ||
          selectedItems.some(
            (item) => !VALID_ITEMS.includes(item)
          )
        ) {
          return res.status(400).json({
            success: false,
            message:
              "Select at least one valid information category.",
          });
        }

        if (
          mimeType === "image/jpeg" ||
          mimeType === "image/png" ||
          mimeType === "image/webp"
        ) {
          const result = await redactImage(
            req.file.buffer,
            selectedItems
          );

          outputBuffer = result.buffer;
        } else if (mimeType === "application/pdf") {
          const result = await protectPdf(
            req.file.buffer,
            selectedItems,
            false
          );

          outputBuffer = result.buffer;
        } else if (
          mimeType ===
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        ) {
          const result = redactDocx(
            req.file.buffer,
            selectedItems
          );

          outputBuffer = result.buffer;
        } else {
          return res.status(400).json({
            success: false,
            message:
              "Custom Privacy currently supports JPG, PNG, WEBP, PDF and DOCX files.",
          });
        }

        suffix = "custom-redacted";
        protectionMessage =
          "Selected information was redacted.";
      }

      // RECRUITER / PROFESSIONAL MODE.
      else if (mode === "recruiter") {
        if (
          mimeType === "image/jpeg" ||
          mimeType === "image/png" ||
          mimeType === "image/webp"
        ) {
          outputBuffer = await cleanImageMetadata(
            req.file.buffer,
            mimeType
          );
        } else if (mimeType === "application/pdf") {
          outputBuffer = await cleanPdfMetadata(
            req.file.buffer
          );
        } else {
          outputBuffer = cleanDocxMetadata(
            req.file.buffer
          );
        }

        suffix = "metadata-cleaned";
        protectionMessage =
          "Hidden document metadata was cleaned.";
      } else {
        return res.status(400).json({
          success: false,
          message: "Invalid protection mode.",
        });
      }

      const originalName = path.parse(
        req.file.originalname
      ).name;

      const extension = path.extname(
        req.file.originalname
      );

      const downloadName =
        `${originalName}-${suffix}${extension}`;

      // PDF protection creates a PDF output.
      // Other modes retain their existing output MIME type.
      const outputMimeType =
        (mode === "social" || mode === "custom") &&
        mimeType === "application/pdf"
          ? "application/pdf"
          : mimeType;

      res.setHeader("Content-Type", outputMimeType);

      res.setHeader(
        "Content-Disposition",
        `attachment; filename="${downloadName}"`
      );

      res.setHeader("X-Protection-Type", suffix);
      res.setHeader("X-Sharing-Mode", mode);
      res.setHeader(
        "X-Protection-Message",
        protectionMessage
      );

      return res.send(outputBuffer);
    } catch (error) {
      console.error("Protection error:", error);

      return res.status(500).json({
        success: false,
        message:
          error.message || "File protection failed.",
      });
    }
  }
);

app.listen(PORT, () => {
  console.log(`DataShadow backend running on port ${PORT}`);
});
