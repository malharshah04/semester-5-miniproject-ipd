import { IsUrl, IsNotEmpty } from 'class-validator';

export class ScanUrlDto {
  @IsUrl({ require_tld: false })
  @IsNotEmpty()
  url!: string;
}
