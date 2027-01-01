import { Test, TestingModule } from '@nestjs/testing';
import { NidsController } from './nids.controller';
import { NidsService, NidsAnalysisResult } from './nids.service';
import { BadRequestException } from '@nestjs/common';

describe('NidsController', () => {
  let controller: NidsController;
  let service: jest.Mocked<NidsService>;

  const mockAnalysisResult: NidsAnalysisResult = {
    success: true,
    totalRecords: 20,
    normalCount: 10,
    attackCount: 10,
    attackPercentage: 50.0,
    hasActualLabels: true,
    confusionMatrix: {
      trueNegative: 10,
      falsePositive: 0,
      falseNegative: 0,
      truePositive: 10,
      accuracy: 1.0,
      precision: 1.0,
      recall: 1.0,
      f1Score: 1.0,
    },
    predictions: [
      {
        index: 1,
        prediction: 'Normal',
        predictedClass: 0,
        confidence: 99.2,
        riskScore: 0.8,
        riskLevel: 'LOW',
        proto: 'udp',
        service: 'dns',
        state: 'CON',
        dur: 0.001,
        sbytes: 130,
        dbytes: 162,
        actualLabel: 'Normal',
        isCorrect: true,
      },
    ],
    modelInfo: {
      algorithm: 'Random Forest',
      dataset: 'UNSW-NB15',
      estimators: 150,
      binaryClassification: 'Normal (0) vs Attack (1)',
    },
    analyzedAt: new Date().toISOString(),
    filename: 'test.csv',
    disclaimer: 'ML-based predictions on historical network flow telemetry.',
  };

  beforeEach(async () => {
    const mockService = {
      analyzeCsv: jest.fn().mockResolvedValue(mockAnalysisResult),
      getSampleCsv: jest.fn().mockResolvedValue('id,proto,service\n1,tcp,http'),
      getStatus: jest.fn().mockReturnValue({
        status: 'READY',
        model: 'Random Forest Classifier (150 Estimators)',
        benchmarkDataset: 'UNSW-NB15',
        classification: 'Binary (0: Normal, 1: Attack)',
        preprocessing: 'Median Imputation + One-Hot Encoding',
        featuresExcluded: ['id', 'label', 'attack_cat'],
        pythonEngine: 'python',
      }),
    };

    const module: TestingModule = await Test.createTestingModule({
      controllers: [NidsController],
      providers: [
        {
          provide: NidsService,
          useValue: mockService,
        },
      ],
    }).compile();

    controller = module.get<NidsController>(NidsController);
    service = module.get(NidsService);
  });

  it('should be defined', () => {
    expect(controller).toBeDefined();
  });

  it('should return status from nidsService.getStatus', () => {
    const status = controller.getStatus();
    expect(status.status).toBe('READY');
    expect(status.model).toContain('150 Estimators');
  });

  it('should handle json body upload and return analysis', async () => {
    const mockReq = { isMultipart: () => false } as any;
    const body = { csvContent: 'id,dur,proto\n1,0.01,tcp', filename: 'custom.csv' };

    const res = await controller.uploadAndAnalyzeCsv(mockReq, body);
    expect(service.analyzeCsv).toHaveBeenCalledWith(body.csvContent, body.filename);
    expect(res).toEqual(mockAnalysisResult);
  });

  it('should analyze sample types successfully', async () => {
    const res = await controller.analyzeSample({ type: 'mixed' });
    expect(service.getSampleCsv).toHaveBeenCalledWith('mixed');
    expect(res).toEqual(mockAnalysisResult);
  });

  it('should throw BadRequestException on invalid sample type', async () => {
    await expect(controller.analyzeSample({ type: 'invalid' as any })).rejects.toThrow(BadRequestException);
  });
});
