import { Injectable, Logger, BadRequestException, InternalServerErrorException } from '@nestjs/common';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { execFile } from 'child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);

export interface ConfusionMatrix {
  trueNegative: number;
  falsePositive: number;
  falseNegative: number;
  truePositive: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
}

export interface NidsPredictionRecord {
  index: number;
  prediction: 'Normal' | 'Attack';
  predictedClass: number;
  confidence: number;
  riskScore: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  proto: string;
  service: string;
  state: string;
  dur: number;
  sbytes: number;
  dbytes: number;
  actualLabel?: 'Normal' | 'Attack';
  isCorrect?: boolean;
}

export interface NidsAnalysisResult {
  success: boolean;
  totalRecords: number;
  normalCount: number;
  attackCount: number;
  attackPercentage: number;
  hasActualLabels: boolean;
  confusionMatrix: ConfusionMatrix | null;
  predictions: NidsPredictionRecord[];
  truncated?: boolean;
  modelInfo: {
    algorithm: string;
    dataset: string;
    estimators: number;
    binaryClassification: string;
  };
  analyzedAt: string;
  filename?: string;
  disclaimer: string;
  error?: string;
}

@Injectable()
export class NidsService {
  private readonly logger = new Logger(NidsService.name);
  private pythonPath: string;
  private scriptPath: string;

  constructor() {
    // Resolve Python interpreter in local virtualenv or system fallback
    const venvPythonWin = path.resolve(process.cwd(), 'ml', '.venv', 'Scripts', 'python.exe');
    const venvPythonUnix = path.resolve(process.cwd(), 'ml', '.venv', 'bin', 'python');

    if (fs.existsSync(venvPythonWin)) {
      this.pythonPath = venvPythonWin;
    } else if (fs.existsSync(venvPythonUnix)) {
      this.pythonPath = venvPythonUnix;
    } else {
      this.pythonPath = 'python';
    }

    // Resolve prediction script path
    const mlScript = path.resolve(process.cwd(), 'ml', 'nids', 'predict.py');
    const srcModelScript = path.resolve(process.cwd(), 'src', 'nids', 'model', 'predict.py');
    const srcScript = path.resolve(__dirname, 'model', 'predict.py');

    if (fs.existsSync(mlScript)) {
      this.scriptPath = mlScript;
    } else if (fs.existsSync(srcModelScript)) {
      this.scriptPath = srcModelScript;
    } else if (fs.existsSync(srcScript)) {
      this.scriptPath = srcScript;
    } else {
      this.scriptPath = mlScript;
    }

    this.logger.log(`[NIDS] Initialized with Python: ${this.pythonPath} | Script: ${this.scriptPath}`);
  }

  /**
   * Analyzes an uploaded CSV string/buffer containing network traffic flow records.
   */
  async analyzeCsv(csvContent: string, filename = 'uploaded_traffic.csv'): Promise<NidsAnalysisResult> {
    const trimmed = (csvContent || '').trim();
    if (!trimmed) {
      throw new BadRequestException('CSV file content is empty.');
    }

    // Basic format validation
    const lines = trimmed.split(/\r?\n/).filter(line => line.trim().length > 0);
    if (lines.length < 2) {
      throw new BadRequestException('CSV file must contain a header row and at least one data row.');
    }

    // Check row limit for real-time inference safety (max 10,000 rows)
    const MAX_ROWS = 10000;
    if (lines.length - 1 > MAX_ROWS) {
      throw new BadRequestException(`CSV file exceeds maximum limit of ${MAX_ROWS.toLocaleString()} records.`);
    }

    // Verify header has comma separation
    const header = lines[0].toLowerCase();
    if (!header.includes(',')) {
      throw new BadRequestException('Invalid CSV format: header must be comma-separated.');
    }

    // Write to a temporary file
    const tempDir = os.tmpdir();
    const tempFilePath = path.join(tempDir, `nids_${Date.now()}_${Math.random().toString(36).substring(2, 8)}.csv`);

    try {
      await fs.promises.writeFile(tempFilePath, trimmed, 'utf-8');

      // Execute Python prediction pipeline
      const { stdout, stderr } = await execFileAsync(this.pythonPath, [this.scriptPath, tempFilePath], {
        timeout: 30000,
        maxBuffer: 20 * 1024 * 1024,
      });

      if (stderr && stderr.trim().length > 0) {
        this.logger.warn(`[NIDS] Python stderr: ${stderr.slice(0, 300)}`);
      }

      const output = JSON.parse(stdout.trim());
      if (output.error || !output.success) {
        throw new BadRequestException(output.error || 'Failed to process CSV traffic data.');
      }

      return {
        ...output,
        filename,
        analyzedAt: new Date().toISOString(),
        disclaimer: 'ML-based predictions on historical network flow telemetry (UNSW-NB15). Not verified live network attacks.',
      };
    } catch (err: any) {
      this.logger.error(`[NIDS] Prediction error: ${err.message}`, err.stack);
      if (err instanceof BadRequestException) {
        throw err;
      }
      throw new InternalServerErrorException(
        `Failed to run NIDS prediction: ${err.message || 'Unknown Python execution error'}`
      );
    } finally {
      // Clean up temporary file safely
      try {
        if (fs.existsSync(tempFilePath)) {
          await fs.promises.unlink(tempFilePath);
        }
      } catch (cleanErr) {
        this.logger.warn(`[NIDS] Failed to cleanup temp file: ${tempFilePath}`, cleanErr);
      }
    }
  }

  /**
   * Retrieves bundled sample datasets for instant demonstration.
   */
  async getSampleCsv(type: 'normal' | 'attacks' | 'mixed' | 'unlabelled'): Promise<string> {
    const filenameMap: Record<string, string> = {
      normal: 'sample_normal.csv',
      attacks: 'sample_attacks.csv',
      mixed: 'sample_mixed.csv',
      unlabelled: 'sample_unlabelled.csv',
    };

    const targetFile = filenameMap[type];
    if (!targetFile) {
      throw new BadRequestException(`Sample CSV for type '${type}' not found.`);
    }

    const candidatePaths = [
      path.resolve(process.cwd(), 'ml', 'nids', 'samples', targetFile),
      path.resolve(__dirname, 'samples', targetFile),
    ];

    for (const p of candidatePaths) {
      if (fs.existsSync(p)) {
        return await fs.promises.readFile(p, 'utf-8');
      }
    }

    throw new BadRequestException(`Sample CSV for type '${type}' not found.`);
  }

  /**
   * Returns current NIDS model and service status.
   */
  getStatus() {
    const modelExists =
      fs.existsSync(path.resolve(process.cwd(), 'src', 'nids', 'model', 'intrusion_detection_model.pkl')) ||
      fs.existsSync(path.resolve(process.cwd(), 'ml', 'nids', 'intrusion_detection_model.pkl')) ||
      fs.existsSync(path.resolve(__dirname, 'model', 'intrusion_detection_model.pkl'));

    return {
      status: modelExists ? 'READY' : 'DEGRADED',
      model: 'Random Forest Classifier (150 Estimators)',
      modelSource: 'intrusion_detection_model.pkl (Original Mini Project Model)',
      benchmarkDataset: 'UNSW-NB15',
      classification: 'Binary (0: Normal, 1: Attack)',
      preprocessing: 'Median Imputation (numerical) + Most-Frequent Imputation & One-Hot Encoding (proto, service, state)',
      featuresExcluded: ['id', 'label', 'attack_cat'],
      pythonEngine: this.pythonPath,
    };
  }
}
