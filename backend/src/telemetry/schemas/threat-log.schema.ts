import { Prop, Schema, SchemaFactory } from '@nestjs/mongoose';
import { Document } from 'mongoose';

export type ThreatLogDocument = ThreatLog & Document;

@Schema({ timestamps: true })
export class ThreatLog {
  @Prop({ required: true })
  url!: string;

  @Prop({ required: true })
  riskScore!: number;

  @Prop({ default: 'benign' })
  status!: string;

  @Prop()
  ipAddress?: string;
}

export const ThreatLogSchema = SchemaFactory.createForClass(ThreatLog);
