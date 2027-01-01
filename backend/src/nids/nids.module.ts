import { Module } from '@nestjs/common';
import { NidsController } from './nids.controller';
import { NidsService } from './nids.service';

@Module({
  controllers: [NidsController],
  providers: [NidsService],
  exports: [NidsService],
})
export class NidsModule {}
