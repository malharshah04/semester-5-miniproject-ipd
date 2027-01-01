import { Test, TestingModule } from '@nestjs/testing';
import { ThreatIntelController } from './threat-intel.controller';
import { ThreatIntelService } from './threat-intel.service';

describe('ThreatIntelController', () => {
  let controller: ThreatIntelController;
  let service: jest.Mocked<ThreatIntelService>;

  beforeEach(async () => {
    const mockService = {
      analyzeUrl: jest.fn(),
    };

    const module: TestingModule = await Test.createTestingModule({
      controllers: [ThreatIntelController],
      providers: [
        {
          provide: ThreatIntelService,
          useValue: mockService,
        },
      ],
    }).compile();

    controller = module.get<ThreatIntelController>(ThreatIntelController);
    service = module.get(ThreatIntelService);
  });

  it('should call threatIntelService.analyzeUrl with the provided URL', async () => {
    const mockResult = {
      url: 'https://test.com',
      isSafe: true,
      riskScore: 5,
      action: 'ALLOW' as const,
      verdict: 'CLEAN' as const,
      reason: null,
      providerQueried: true,
      providerStatus: 'NO_MATCH' as const,
      threats: [],
      checkedAt: new Date().toISOString(),
    };

    service.analyzeUrl.mockResolvedValue(mockResult);

    const result = await controller.analyzeUrl({ url: 'https://test.com' });

    expect(service.analyzeUrl).toHaveBeenCalledWith('https://test.com');
    expect(result).toBe(mockResult);
  });
});
