import { IsString, IsNotEmpty, IsOptional, MaxLength } from 'class-validator';

export class AnalyzeCsvBodyDto {
  @IsString()
  @IsNotEmpty()
  @MaxLength(15 * 1024 * 1024, { message: 'CSV content must not exceed 15MB.' })
  csvContent!: string;

  @IsString()
  @IsOptional()
  filename?: string;
}

export class AnalyzeSampleDto {
  @IsString()
  @IsNotEmpty()
  type!: 'normal' | 'attacks' | 'mixed' | 'unlabelled';
}
