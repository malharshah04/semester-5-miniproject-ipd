import { Test, TestingModule } from '@nestjs/testing';
import { NidsService } from './nids.service';
import { BadRequestException } from '@nestjs/common';

describe('NidsService', () => {
  let service: NidsService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [NidsService],
    }).compile();

    service = module.get<NidsService>(NidsService);
  });

  it('should be defined', () => {
    expect(service).toBeDefined();
  });

  it('should report status metadata', () => {
    const status = service.getStatus();
    expect(status).toHaveProperty('status');
    expect(status).toHaveProperty('model');
    expect(status.benchmarkDataset).toBe('UNSW-NB15');
    expect(status.featuresExcluded).toContain('label');
    expect(status.featuresExcluded).toContain('attack_cat');
    expect(status.featuresExcluded).toContain('id');
  });

  it('should reject empty CSV content', async () => {
    await expect(service.analyzeCsv('')).rejects.toThrow(BadRequestException);
    await expect(service.analyzeCsv('   ')).rejects.toThrow(BadRequestException);
  });

  it('should reject CSV with header only and no data rows', async () => {
    await expect(service.analyzeCsv('id,proto,service,state')).rejects.toThrow(BadRequestException);
  });

  it('should reject non-comma separated header', async () => {
    await expect(service.analyzeCsv('invalidheaderwithoutcommas\ndatarow')).rejects.toThrow(BadRequestException);
  });

  it('should retrieve bundled sample files', async () => {
    const mixedSample = await service.getSampleCsv('mixed');
    expect(typeof mixedSample).toBe('string');
    expect(mixedSample).toContain('proto');
  });

  it('should throw BadRequestException on unknown sample type', async () => {
    await expect(service.getSampleCsv('nonexistent' as any)).rejects.toThrow(BadRequestException);
  });
});
