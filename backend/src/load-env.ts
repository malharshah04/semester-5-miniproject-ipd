import { existsSync } from 'fs';

// ENABLE_MONGO is read while the modules are being defined, which is before
// ConfigModule loads .env. Loading the file first makes the setting work.
if (existsSync('.env')) {
  process.loadEnvFile('.env');
}
