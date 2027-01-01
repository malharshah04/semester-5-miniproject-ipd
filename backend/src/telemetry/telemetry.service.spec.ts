import { Test, TestingModule } from '@nestjs/testing';
import { getModelToken } from '@nestjs/mongoose';
import { TelemetryService } from './telemetry.service';
import { ThreatIntelService } from '../threat-intel/threat-intel.service';
import { ThreatLog } from './schemas/threat-log.schema';

describe('TelemetryService', () => {
  let service: TelemetryService;
  let threatIntelService: jest.Mocked<ThreatIntelService>;
  let mockModelSave: jest.Mock;

  class MockThreatLogModel {
    constructor(public data: any) {}
    save = mockModelSave;
  }

  beforeEach(async () => {
    mockModelSave = jest.fn().mockResolvedValue({});

    const mockThreatIntel = {
      analyzeUrl: jest.fn(),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        TelemetryService,
        {
          provide: getModelToken(ThreatLog.name),
          useValue: MockThreatLogModel,
        },
        {
          provide: ThreatIntelService,
          useValue: mockThreatIntel,
        },
      ],
    }).compile();

    service = module.get<TelemetryService>(TelemetryService);
    threatIntelService = module.get(ThreatIntelService);
  });

  afterEach(() => {
    jest.clearAllMocks();
  });

  it('should delegate threat evaluation to ThreatIntelService and preserve telemetry contract for clean URLs', async () => {
    threatIntelService.analyzeUrl.mockResolvedValue({
      url: 'https://safe-domain.org',
      isSafe: true,
      riskScore: 5,
      action: 'ALLOW',
      verdict: 'CLEAN',
      reason: null,
      providerQueried: true,
      providerStatus: 'NO_MATCH',
      threats: [],
      checkedAt: new Date().toISOString(),
    });

    const result = await service.scanUrl('https://safe-domain.org', '127.0.0.1');

    expect(result).toEqual({
      url: 'https://safe-domain.org',
      isSafe: true,
      riskScore: 5,
      action: 'ALLOW',
      reason: null,
    });
    expect(mockModelSave).toHaveBeenCalledTimes(1);
  });

  it('should delegate threat evaluation and preserve BLOCK contract for malicious URLs', async () => {
    threatIntelService.analyzeUrl.mockResolvedValue({
      url: 'https://phishing.net',
      isSafe: false,
      riskScore: 95,
      action: 'BLOCK',
      verdict: 'MALICIOUS',
      reason: 'Matches known phishing signatures.',
      providerQueried: false,
      providerStatus: 'DISABLED',
      threats: [],
      checkedAt: new Date().toISOString(),
    });

    const result = await service.scanUrl('https://phishing.net', '192.168.1.1');

    expect(result).toEqual({
      url: 'https://phishing.net',
      isSafe: false,
      riskScore: 95,
      action: 'BLOCK',
      reason: 'Matches known phishing signatures.',
    });
    expect(mockModelSave).toHaveBeenCalledTimes(1);
  });

  it('CRITICAL: should NOT fail open if MongoDB throws an error; malicious verdict MUST be preserved', async () => {
    // Database connection or write error
    mockModelSave.mockRejectedValue(new Error('MongoNetworkError: connection refused'));

    threatIntelService.analyzeUrl.mockResolvedValue({
      url: 'https://confirmed-malicious.com',
      isSafe: false,
      riskScore: 98,
      action: 'BLOCK',
      verdict: 'MALICIOUS',
      reason: 'Confirmed malicious by threat provider.',
      providerQueried: true,
      providerStatus: 'SUCCESS',
      threats: [],
      checkedAt: new Date().toISOString(),
    });

    const result = await service.scanUrl('https://confirmed-malicious.com', '10.0.0.1');

    // The security verdict must NOT be compromised by DB failure
    expect(result.action).toBe('BLOCK');
    expect(result.isSafe).toBe(false);
    expect(result.riskScore).toBe(98);
    expect(result.reason).toBe('Confirmed malicious by threat provider.');
  });
});
