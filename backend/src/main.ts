import './load-env';
import { NestFactory } from '@nestjs/core';
import { FastifyAdapter, NestFastifyApplication } from '@nestjs/platform-fastify';
import { ValidationPipe, VersioningType } from '@nestjs/common';
import fastifyMultipart from '@fastify/multipart';
import fastifyRateLimit from '@fastify/rate-limit';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create<NestFastifyApplication>(
    AppModule,
    new FastifyAdapter(),
  );

  await app.register(fastifyMultipart, {
    limits: {
      fileSize: 15 * 1024 * 1024,
    },
  });

  // At most 60 requests a minute from one visitor.
  await app.register(fastifyRateLimit, { max: 60, timeWindow: '1 minute' });

  // Only these websites may call the API from a browser.
  app.enableCors({
    origin: (process.env.WEB_ORIGIN || 'http://localhost:3000').split(',').map((o) => o.trim()),
    methods: 'GET,HEAD,POST',
  });

  app.setGlobalPrefix('api');
  app.enableVersioning({
    type: VersioningType.URI,
    defaultVersion: '1',
  });

  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      transform: true,
      forbidNonWhitelisted: true,
    }),
  );

  const port = process.env.PORT || 3001;
  await app.listen(port, process.env.HOST || '127.0.0.1');
  console.log(`Backend is running on: http://localhost:${port}`);
}
bootstrap();
