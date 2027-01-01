import { Test, TestingModule } from '@nestjs/testing';
import { MlClassifierService } from './ml-classifier.service';
import * as fs from 'fs';
import * as path from 'path';

describe('MlClassifierService', () => {
  let service: MlClassifierService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [MlClassifierService],
    }).compile();

    service = module.get<MlClassifierService>(MlClassifierService);
    service.onModuleInit();
  });

  describe('Model Loading & Initialization', () => {
    it('should successfully load the model artifact and report isAvailable() as true', () => {
      expect(service.isAvailable()).toBe(true);
    });

    it('should handle missing model artifact gracefully without crashing and return available: false', () => {
      const missingService = new MlClassifierService();
      const loaded = missingService.loadModel('C:\\non_existent_dir\\missing_model.json');

      expect(loaded).toBe(false);
      expect(missingService.isAvailable()).toBe(false);

      const result = missingService.classifyUrl('https://example.com');
      expect(result.available).toBe(false);
      expect(result.predictedClass).toBe('BENIGN');
      expect(result.rawScore).toBe(0.0);
      expect(result.topContributors).toEqual([]);
    });

    it('should handle corrupt JSON model artifact gracefully without crashing', () => {
      const corruptService = new MlClassifierService();
      const tempPath = path.resolve(__dirname, 'temp_corrupt.json');
      fs.writeFileSync(tempPath, '{ corrupt_json: [ invalid }');

      try {
        const loaded = corruptService.loadModel(tempPath);
        expect(loaded).toBe(false);
        expect(corruptService.isAvailable()).toBe(false);
      } finally {
        if (fs.existsSync(tempPath)) fs.unlinkSync(tempPath);
      }
    });

    it('should reject model artifact with corrupted tree structures and remain safely offline', () => {
      const corruptTreeService = new MlClassifierService();
      const tempPath = path.resolve(__dirname, 'temp_corrupt_trees.json');
      // Model artifact with malformed trees missing children_left
      const badArtifact = {
        model_type: 'RandomForestClassifier',
        version: '1.0.0',
        n_estimators: 1,
        trees: [{ invalid_key: true }],
      };
      fs.writeFileSync(tempPath, JSON.stringify(badArtifact));

      try {
        const loaded = corruptTreeService.loadModel(tempPath);
        expect(loaded).toBe(false);
        expect(corruptTreeService.isAvailable()).toBe(false);

        const res = corruptTreeService.classifyUrl('https://example.com');
        expect(res.available).toBe(false);
        expect(res.rawScore).toBe(0.0);
        expect(res.predictedClass).toBe('BENIGN');
      } finally {
        if (fs.existsSync(tempPath)) fs.unlinkSync(tempPath);
      }
    });
  });

  describe('Feature Extraction', () => {
    it('should extract exactly 18 numerical features', () => {
      const { features, vector } = service.extractFeatures('https://github.com/nestjs/nest');

      expect(service.FEATURE_NAMES).toHaveLength(18);
      expect(vector).toHaveLength(18);
      expect(Object.keys(features)).toHaveLength(18);
    });

    it('should handle URLs without scheme by prepending http:// internally', () => {
      const { features } = service.extractFeatures('example.com/test');
      expect(features.hostname_length).toBe('example.com'.length);
      expect(features.path_length).toBe('/test'.length);
    });

    it('should calculate Shannon entropy correctly', () => {
      expect(service.calculateEntropy('')).toBe(0);
      expect(service.calculateEntropy('aaaa')).toBe(0);
      const highEntropy = service.calculateEntropy('x89q23jsdf09234jk');
      expect(highEntropy).toBeGreaterThan(3.0);
    });

    it('should detect IPv4 hostnames accurately', () => {
      expect(service.isIpv4Hostname('127.0.0.1')).toBe(true);
      expect(service.isIpv4Hostname('192.168.1.100')).toBe(true);
      expect(service.isIpv4Hostname('45.33.32.156')).toBe(true);
      expect(service.isIpv4Hostname('example.com')).toBe(false);
      expect(service.isIpv4Hostname('999.999.999.999')).toBe(false);
      expect(service.isIpv4Hostname('not.an.ip.address')).toBe(false);
    });

    it('should count subdomains correctly excluding main domain and TLD', () => {
      expect(service.countSubdomains('example.com')).toBe(0);
      expect(service.countSubdomains('docs.nestjs.com')).toBe(1);
      expect(service.countSubdomains('api.v1.auth.example.com')).toBe(3);
    });

    it('should handle malformed, empty, or adversarial input strings safely without throwing', () => {
      expect(() => service.extractFeatures('')).not.toThrow();
      expect(() => service.extractFeatures(':::invalid:::')).not.toThrow();
      expect(() => service.extractFeatures('http://')).not.toThrow();
      expect(() => service.extractFeatures('https://a'.repeat(2000))).not.toThrow();

      const emptyRes = service.classifyUrl('');
      expect(emptyRes).toBeDefined();
      expect(emptyRes.predictedClass).toBeDefined();
    });

    it('should count suspicious phishing keywords in URL', () => {
      const url = 'http://secure-login-verify-account.com/signin/update.php';
      const { features } = service.extractFeatures(url);

      expect(features.suspicious_token_count).toBeGreaterThanOrEqual(4);
    });
  });

  describe('Classification & Decision Forest Execution', () => {
    it('should classify known legitimate developer documentation with advisory benign score', () => {
      const result = service.classifyUrl('https://docs.python.org/3/library/unittest.html');

      expect(result.available).toBe(true);
      expect(result.rawScore).toBeLessThan(0.5);
      expect(result.predictedClass).toBe('BENIGN');
      expect(result.decisionThreshold).toBe(0.5);
      expect(result.modelFeatureImportances).toHaveLength(5);
      expect(result.modelFeatureImportances[0].globalImportance).toBeGreaterThan(0);
      expect(result.topContributors).toHaveLength(5);
    });


    it('should classify high-risk IP payload URLs with advisory malicious score', () => {
      const result = service.classifyUrl('http://185.220.101.45/bin/payload.exe?user=verify&auth=login');

      expect(result.available).toBe(true);
      expect(result.rawScore).toBeGreaterThan(0.5);
      expect(result.predictedClass).toBe('MALICIOUS');
    });

    it('should produce bounded rawScore between 0.0 and 1.0', () => {
      const urls = [
        'https://google.com',
        'https://github.com/torvalds/linux',
        'http://phishing-site-with-many-subdomains.account-verify.xyz/login.php',
        'http://192.168.1.1/admin',
      ];

      for (const u of urls) {
        const res = service.classifyUrl(u);
        expect(res.rawScore).toBeGreaterThanOrEqual(0.0);
        expect(res.rawScore).toBeLessThanOrEqual(1.0);
      }
    });
  });
});
