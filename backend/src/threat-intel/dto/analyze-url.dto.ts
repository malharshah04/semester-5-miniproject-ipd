import { IsUrl, IsNotEmpty, IsOptional, IsBoolean } from 'class-validator';

export class AnalyzeUrlDto {
  @IsUrl({ require_tld: false })
  @IsNotEmpty()
  url!: string;

  @IsOptional()
  @IsBoolean()
  includeDetails?: boolean;
}
