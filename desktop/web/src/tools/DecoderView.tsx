import * as React from "react";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  BarChart3,
  Binary,
  BookOpen,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  Columns2,
  Copy,
  Eye,
  EyeOff,
  FileArchive,
  FileSearch,
  Filter,
  Globe,
  Hash,
  KeyRound,
  PanelLeftClose,
  PanelLeftOpen,
  Pilcrow,
  Plus,
  Rows2,
  Save,
  Search,
  Sparkles,
  Square,
  TextCursorInput,
  Trash2,
  Type,
  WrapText,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { highlightHttpLine } from "@/lib/http";
import { useI18n } from "@/lib/i18n";
import { formatShortcut } from "@/lib/platform";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { DynamicTabStrip } from "@/components/workbench/SubTabStrip";
import { RightRailDock } from "@/components/workbench/RightRailDock";
import { HexEditor } from "@/components/workbench/HexEditor";
import { backend } from "@/bridge/client";
import type { DecoderAnalysisDto, DecoderStep } from "@/bridge/types";

export interface DecoderTabModel {
  id: string;
  title: string;
  input: string;
  steps: DecoderStep[];
}

interface DecoderViewProps {
  tabs: DecoderTabModel[];
  activeId: string;
  onSelectTab: (id: string) => void;
  onAddTab: () => void;
  onCloseTab: (id: string) => void;
  onUpdateTab: (id: string, patch: Partial<DecoderTabModel>) => void;
  onOpenSettings: (page: string) => void;
}

type LayoutMode = "side" | "stack" | "tabs";
type PaneViewMode = "pretty" | "raw" | "hex";

type PaletteCategoryId =
  | "encoding"
  | "crypto"
  | "hashing"
  | "compression"
  | "web"
  | "extractors"
  | "text"
  | "forensics";

type CanonicalOpId =
  | "base64"
  | "base32"
  | "base58"
  | "base85"
  | "ascii_hex"
  | "binary"
  | "octal"
  | "decimal"
  | "url"
  | "html"
  | "unicode_escape"
  | "punycode"
  | "invisible_unicode"
  | "morse_code"
  | "xor"
  | "xor_brute"
  | "rot13"
  | "rot47"
  | "caesar"
  | "atbash"
  | "vigenere"
  | "rail_fence"
  | "aes"
  | "rc4"
  | "hash"
  | "hmac"
  | "crc32"
  | "adler32"
  | "fnv1a"
  | "pbkdf2"
  | "compression"
  | "jwt_decode"
  | "jwt_modify"
  | "parse_url"
  | "parse_cookie"
  | "defang_url"
  | "ip_convert"
  | "basic_auth"
  | "extract_urls"
  | "extract_ips"
  | "extract_emails"
  | "extract_domains"
  | "extract_strings"
  | "regex_extract"
  | "json_format"
  | "json_path"
  | "xml_pretty"
  | "convert_charset"
  | "string_escape"
  | "reverse"
  | "case_transform"
  | "find_replace"
  | "split_join"
  | "sort_unique"
  | "slice"
  | "unix_timestamp"
  | "number_base"
  | "file_magic"
  | "byte_frequency";

interface PaletteItemSpec {
  id: string;
  canonicalOp: CanonicalOpId;
  category: PaletteCategoryId;
  labelEn: string;
  labelKo: string;
  descEn: string;
  descKo: string;
  keywords: string[];
  createStep: () => DecoderStep;
}

interface PaletteCategorySpec {
  id: PaletteCategoryId;
  labelEn: string;
  labelKo: string;
  icon: React.ComponentType<{ className?: string }>;
}

interface RecipeLibraryEntry {
  id: string;
  name: string;
  nameKo?: string;
  description: string;
  descriptionKo?: string;
  kind: "saved" | "template";
  steps: Array<Omit<DecoderStep, "id">>;
}

const CHARSET_LIST = [
  "UTF-8",
  "EUC-KR",
  "CP949",
  "ISO-8859-1",
  "Windows-1252",
  "Shift_JIS",
  "EUC-JP",
  "GBK",
  "GB18030",
  "Big5",
  "UTF-16LE",
  "UTF-16BE",
] as const;

const HASH_ALGORITHMS = [
  "MD5",
  "SHA-1",
  "SHA-224",
  "SHA-256",
  "SHA-384",
  "SHA-512",
] as const;

const HMAC_ALGORITHMS = ["SHA-256", "SHA-1", "SHA-512", "MD5"] as const;

const RADIX_VALUES = Array.from({ length: 35 }, (_, i) => i + 2);

function makeStepId(): string {
  return `st-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
}

const PALETTE_CATEGORIES: PaletteCategorySpec[] = [
  {
    id: "encoding",
    labelEn: "Data Format & Encoding",
    labelKo: "데이터 포맷 / 인코딩",
    icon: Binary,
  },
  {
    id: "crypto",
    labelEn: "Encryption & Ciphers",
    labelKo: "암호화 / 고전 암호",
    icon: KeyRound,
  },
  {
    id: "hashing",
    labelEn: "Hashing & Checksums",
    labelKo: "해시 / 체크섬",
    icon: Hash,
  },
  {
    id: "compression",
    labelEn: "Compression",
    labelKo: "압축 / 해제",
    icon: FileArchive,
  },
  {
    id: "web",
    labelEn: "Web, JWT & Networking",
    labelKo: "웹 / JWT / 네트워크",
    icon: Globe,
  },
  {
    id: "extractors",
    labelEn: "Extractors",
    labelKo: "추출기",
    icon: Filter,
  },
  {
    id: "text",
    labelEn: "Text & Formatting",
    labelKo: "텍스트 / 포맷팅",
    icon: Type,
  },
  {
    id: "forensics",
    labelEn: "Date, Base & Forensics",
    labelKo: "날짜 / 진법 / 포렌식",
    icon: FileSearch,
  },
];

const PALETTE_ITEMS: PaletteItemSpec[] = [
  // 1. Data Format & Encoding (14)
  {
    id: "base64",
    canonicalOp: "base64",
    category: "encoding",
    labelEn: "Base64",
    labelKo: "Base64",
    descEn: "Standard or URL-safe Base64 encoding and decoding",
    descKo: "표준 및 URL-safe Base64 인코딩/디코딩",
    keywords: ["b64", "base64url", "rfc4648", "인코딩", "디코딩"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "base64",
      alphabet: "standard",
      padding: true,
    }),
  },
  {
    id: "base32",
    canonicalOp: "base32",
    category: "encoding",
    labelEn: "Base32",
    labelKo: "Base32",
    descEn: "RFC 4648 Base32 encoding and decoding with optional padding",
    descKo: "RFC 4648 Base32 인코딩/디코딩 (패딩 선택)",
    keywords: ["b32", "rfc4648", "totp", "otp", "인코딩"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "base32",
      padding: true,
    }),
  },
  {
    id: "base58",
    canonicalOp: "base58",
    category: "encoding",
    labelEn: "Base58",
    labelKo: "Base58",
    descEn: "Bitcoin alphabet Base58 encoding and decoding",
    descKo: "Bitcoin 알파벳 기반 Base58 인코딩/디코딩",
    keywords: ["b58", "bitcoin", "btc", "ipfs", "인코딩"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "base58",
    }),
  },
  {
    id: "base85",
    canonicalOp: "base85",
    category: "encoding",
    labelEn: "Base85 (ASCII85)",
    labelKo: "Base85 (ASCII85)",
    descEn: "Adobe ASCII85 or RFC 1924 Base85 encoding and decoding",
    descKo: "Adobe ASCII85 및 RFC 1924 Base85 변환",
    keywords: ["ascii85", "rfc1924", "b85", "adobe", "인코딩"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "base85",
      alphabet: "ascii85",
    }),
  },
  {
    id: "ascii_hex",
    canonicalOp: "ascii_hex",
    category: "encoding",
    labelEn: "ASCII Hex",
    labelKo: "ASCII Hex (16진수)",
    descEn: "Convert between bytes and hexadecimal with custom delimiters",
    descKo: "바이트와 16진수 문자열 간 변환 (구분자 선택)",
    keywords: ["hex", "hexadecimal", "0x", "\\x", "16진수", "바이트"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "ascii_hex",
      delimiter: "none",
    }),
  },
  {
    id: "binary",
    canonicalOp: "binary",
    category: "encoding",
    labelEn: "Binary",
    labelKo: "Binary (2진수)",
    descEn: "Convert bytes to 8-bit binary groups and back",
    descKo: "바이트와 8비트 2진수 문자열 간 변환",
    keywords: ["bin", "bits", "01", "2진수", "바이너리"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "binary",
      delimiter: "space",
    }),
  },
  {
    id: "octal",
    canonicalOp: "octal",
    category: "encoding",
    labelEn: "Octal",
    labelKo: "Octal (8진수)",
    descEn: "Convert bytes to octal sequences or escaped octal",
    descKo: "바이트와 8진수 시퀀스 간 변환",
    keywords: ["oct", "base8", "8진수"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "octal",
      delimiter: "space",
    }),
  },
  {
    id: "decimal",
    canonicalOp: "decimal",
    category: "encoding",
    labelEn: "Decimal",
    labelKo: "Decimal (10진수 바이트)",
    descEn: "Convert bytes to decimal charcodes (0..255) and back",
    descKo: "바이트와 10진수 문자 코드(0..255) 간 변환",
    keywords: ["dec", "charcode", "ascii", "10진수"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "decimal",
      delimiter: "space",
    }),
  },
  {
    id: "url",
    canonicalOp: "url",
    category: "encoding",
    labelEn: "URL",
    labelKo: "URL 인코딩",
    descEn: "Percent-encode key chars, all bytes, or Unicode %uXXXX",
    descKo: "URL 퍼센트 인코딩 및 디코딩 (+ 공백 옵션)",
    keywords: ["percent", "uri", "query", "plus", "space", "퍼센트"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "url",
      mode: "key",
      plusAsSpace: true,
    }),
  },
  {
    id: "html",
    canonicalOp: "html",
    category: "encoding",
    labelEn: "HTML Entities",
    labelKo: "HTML 엔티티",
    descEn: "Encode or decode named, decimal, and hex HTML entities",
    descKo: "HTML 이름/10진/16진 엔티티 인코딩 및 디코딩",
    keywords: ["entity", "entities", "xss", "amp", "lt", "엔티티"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "html",
      mode: "key",
    }),
  },
  {
    id: "unicode_escape",
    canonicalOp: "unicode_escape",
    category: "encoding",
    labelEn: "Unicode Escape",
    labelKo: "유니코드 이스케이프",
    descEn: "Encode or decode \\uXXXX, \\u{X}, %uXXXX, and \\xNN escapes",
    descKo: "\\uXXXX, \\u{X}, %uXXXX, \\xNN 유니코드 이스케이프 변환",
    keywords: ["unicode", "utf16", "es6", "%u", "\\u", "유니코드", "한글"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "unicode_escape",
      mode: "utf16",
    }),
  },
  {
    id: "punycode",
    canonicalOp: "punycode",
    category: "encoding",
    labelEn: "Punycode (IDNA)",
    labelKo: "Punycode (한글 도메인 IDNA)",
    descEn: "Convert internationalized domains (xn--...) and Unicode labels",
    descKo: "xn-- 국제화 도메인(IDNA)과 한글/유니코드 도메인 상호 변환",
    keywords: ["idna", "xn--", "domain", "한글", "도메인", "퓨니코드"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "punycode",
      mode: "idna",
    }),
  },
  {
    id: "invisible_unicode",
    canonicalOp: "invisible_unicode",
    category: "encoding",
    labelEn: "Invisible Unicode",
    labelKo: "비가시 유니코드 (Tags)",
    descEn: "Encode or decode Unicode Tags block (U+E0001..U+E007F)",
    descKo: "유니코드 태그 블록(U+E0001..U+E007F) 은닉/복원",
    keywords: ["tags", "prompt", "stealth", "hidden", "유니코드", "은닉"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "encode",
      format: "invisible_unicode",
      wrapTags: true,
    }),
  },
  {
    id: "morse_code",
    canonicalOp: "morse_code",
    category: "encoding",
    labelEn: "Morse Code",
    labelKo: "모스 부호",
    descEn: "Encode text to International Morse code or decode dots/dashes",
    descKo: "국제 모스 부호 인코딩 및 디코딩",
    keywords: ["morse", "sos", "dot", "dash", "모스"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "morse_code",
    }),
  },

  // 2. Encryption & Ciphers (10)
  {
    id: "xor",
    canonicalOp: "xor",
    category: "crypto",
    labelEn: "XOR",
    labelKo: "XOR 암호화",
    descEn: "Repeating-key XOR with UTF-8, hex, or decimal key",
    descKo: "반복 키 XOR 연산 (UTF-8 / Hex / Decimal 키)",
    keywords: ["xor", "cipher", "bitwise", "배타적논리합", "암호화"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "crypto",
      format: "xor",
      key: "",
      keyEncoding: "utf8",
      outputEncoding: "raw",
    }),
  },
  {
    id: "xor_brute",
    canonicalOp: "xor_brute",
    category: "crypto",
    labelEn: "XOR Brute Force",
    labelKo: "XOR 브루트포스",
    descEn: "Score all 256 single-byte XOR keys with optional plaintext crib",
    descKo: "단일 바이트 XOR 키(0x00..0xFF) 전수 분석 및 크립 매칭",
    keywords: ["xor", "brute", "crib", "ctf", "브루트포스", "복호화"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "crypto",
      format: "xor_brute",
      encoding: "hex",
      crib: "",
    }),
  },
  {
    id: "rot13",
    canonicalOp: "rot13",
    category: "crypto",
    labelEn: "ROT13",
    labelKo: "ROT13",
    descEn: "Rotate ASCII letters by 13 (or custom shift)",
    descKo: "영문 알파벳 13자리(또는 지정값) 회전 치환",
    keywords: ["rot", "rotate", "caesar", "치환", "암호"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "crypto",
      format: "rot13",
      shift: 13,
    }),
  },
  {
    id: "rot47",
    canonicalOp: "rot47",
    category: "crypto",
    labelEn: "ROT47",
    labelKo: "ROT47",
    descEn: "Self-inverse rotation across printable ASCII characters (33..126)",
    descKo: "출력 가능 ASCII(33..126) 47자리 대칭 치환",
    keywords: ["rot", "ascii", "치환", "암호"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "crypto",
      format: "rot47",
    }),
  },
  {
    id: "caesar",
    canonicalOp: "caesar",
    category: "crypto",
    labelEn: "Caesar Cipher",
    labelKo: "시저 암호 (Caesar)",
    descEn: "Shift letters forward or backward by a configurable offset",
    descKo: "지정된 이동량만큼 알파벳을 이동하는 시저 암호",
    keywords: ["shift", "rot", "classical", "시저", "카이사르", "암호"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "caesar",
      shift: 3,
    }),
  },
  {
    id: "atbash",
    canonicalOp: "atbash",
    category: "crypto",
    labelEn: "Atbash",
    labelKo: "아트바시 암호 (Atbash)",
    descEn: "Mirror alphabet A..Z to Z..A (self-inverse)",
    descKo: "알파벳 A..Z를 Z..A로 반전하는 대칭 치환 암호",
    keywords: ["mirror", "classical", "아트바시", "치환"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "crypto",
      format: "atbash",
    }),
  },
  {
    id: "vigenere",
    canonicalOp: "vigenere",
    category: "crypto",
    labelEn: "Vigenere",
    labelKo: "비즈네르 암호 (Vigenere)",
    descEn: "Polyalphabetic Vigenere encryption and decryption with keyword",
    descKo: "키워드 기반 다중 치환 비즈네르 암호화/복호화",
    keywords: ["polyalphabetic", "classical", "비즈네르", "암호"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "vigenere",
      key: "KEY",
    }),
  },
  {
    id: "rail_fence",
    canonicalOp: "rail_fence",
    category: "crypto",
    labelEn: "Rail Fence",
    labelKo: "레일 펜스 암호",
    descEn: "Zig-zag transposition cipher with configurable rails and offset",
    descKo: "레일 수와 오프셋을 지정하는 지그재그 전치 암호",
    keywords: ["zigzag", "transposition", "레일펜스", "전치"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "rail_fence",
      rails: 3,
      offset: 0,
    }),
  },
  {
    id: "aes",
    canonicalOp: "aes",
    category: "crypto",
    labelEn: "AES (CBC/CTR/ECB)",
    labelKo: "AES (CBC/CTR/ECB)",
    descEn: "AES-128/192/256 encryption and decryption in CBC, CTR, or ECB",
    descKo: "AES-128/192/256 대칭키 암호화 및 복호화 (CBC/CTR/ECB)",
    keywords: ["cipher", "cbc", "ctr", "ecb", "decrypt", "encrypt", "암호화", "복호화"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "aes",
      mode: "cbc",
      key: "",
      iv: "",
      encoding: "base64",
      alphabet: "base64",
    }),
  },
  {
    id: "rc4",
    canonicalOp: "rc4",
    category: "crypto",
    labelEn: "RC4",
    labelKo: "RC4 스트림 암호",
    descEn: "ARC4 stream cipher with configurable key and ciphertext encoding",
    descKo: "ARC4 스트림 암호화/복호화 (키/출력 인코딩 선택)",
    keywords: ["arc4", "stream", "cipher", "스트림", "암호화"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "rc4",
      key: "",
      keyEncoding: "utf8",
      outputEncoding: "hex",
    }),
  },

  // 3. Hashing & Checksums (6)
  {
    id: "hash",
    canonicalOp: "hash",
    category: "hashing",
    labelEn: "Hash (MD5/SHA-1..512)",
    labelKo: "해시 (MD5/SHA-1..512)",
    descEn: "Compute MD5, SHA-1, SHA-224, SHA-256, SHA-384, or SHA-512 hex digest",
    descKo: "MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 다이제스트 계산",
    keywords: ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "digest", "해시"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "hash",
      format: "hash",
      algorithm: "SHA-256",
    }),
  },
  {
    id: "hmac",
    canonicalOp: "hmac",
    category: "hashing",
    labelEn: "HMAC",
    labelKo: "HMAC 서명",
    descEn: "Keyed HMAC with SHA-256, SHA-1, SHA-512, or MD5",
    descKo: "비밀 키 기반 HMAC 메시지 인증 코드 생성",
    keywords: ["mac", "signature", "secret", "sha256", "서명", "해시"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "crypto",
      format: "hmac",
      algorithm: "SHA-256",
      key: "",
      mode: "hex",
    }),
  },
  {
    id: "crc32",
    canonicalOp: "crc32",
    category: "hashing",
    labelEn: "CRC32",
    labelKo: "CRC32 체크섬",
    descEn: "IEEE 802.3 32-bit cyclic redundancy check",
    descKo: "IEEE 802.3 표준 32비트 CRC 체크섬",
    keywords: ["checksum", "crc", "ieee", "체크섬", "해시"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "hash",
      format: "crc32",
    }),
  },
  {
    id: "adler32",
    canonicalOp: "adler32",
    category: "hashing",
    labelEn: "Adler-32",
    labelKo: "Adler-32 체크섬",
    descEn: "Fast 32-bit Adler checksum used by Zlib",
    descKo: "Zlib에서 사용되는 32비트 Adler 체크섬",
    keywords: ["checksum", "zlib", "체크섬", "해시"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "hash",
      format: "adler32",
    }),
  },
  {
    id: "fnv1a",
    canonicalOp: "fnv1a",
    category: "hashing",
    labelEn: "FNV-1a",
    labelKo: "FNV-1a 해시",
    descEn: "Non-cryptographic 32-bit or 64-bit FNV-1a hash",
    descKo: "32비트 / 64비트 FNV-1a 비암호화 해시",
    keywords: ["fnv", "checksum", "32", "64", "해시"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "hash",
      format: "fnv1a",
      bits: "32",
    }),
  },
  {
    id: "pbkdf2",
    canonicalOp: "pbkdf2",
    category: "hashing",
    labelEn: "PBKDF2-SHA256",
    labelKo: "PBKDF2-SHA256 키 유도",
    descEn: "Derive key with PBKDF2-HMAC-SHA256 using salt, iterations, and length",
    descKo: "솔트와 반복 횟수를 지정한 PBKDF2-HMAC-SHA256 키 유도",
    keywords: ["kdf", "password", "salt", "sha256", "키유도", "해시"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "crypto",
      format: "pbkdf2",
      salt: "",
      iterations: 10000,
      keyLen: 32,
    }),
  },

  // 4. Compression (4)
  {
    id: "gzip",
    canonicalOp: "compression",
    category: "compression",
    labelEn: "Gzip",
    labelKo: "Gzip 압축/해제",
    descEn: "Compress or decompress Gzip streams (RFC 1952)",
    descKo: "Gzip 데이터 압축 및 압축 해제 (RFC 1952)",
    keywords: ["gz", "gunzip", "compress", "decompress", "압축", "해제"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "compression",
      algorithm: "gzip",
      outputEncoding: "raw",
    }),
  },
  {
    id: "zlib",
    canonicalOp: "compression",
    category: "compression",
    labelEn: "Zlib",
    labelKo: "Zlib 압축/해제",
    descEn: "Compress or decompress Zlib wrapper streams (RFC 1950)",
    descKo: "Zlib 헤더 포함 스트림 압축 및 해제 (RFC 1950)",
    keywords: ["inflate", "deflate", "compress", "압축", "해제"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "compression",
      algorithm: "zlib",
      outputEncoding: "raw",
    }),
  },
  {
    id: "raw_deflate",
    canonicalOp: "compression",
    category: "compression",
    labelEn: "Raw DEFLATE",
    labelKo: "Raw DEFLATE 압축/해제",
    descEn: "Compress or decompress raw headerless DEFLATE streams (RFC 1951)",
    descKo: "헤더 없는 Raw DEFLATE 스트림 압축 및 해제 (SAML 등)",
    keywords: ["deflate", "inflate", "saml", "compress", "압축"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "compression",
      algorithm: "raw_deflate",
      outputEncoding: "raw",
    }),
  },
  {
    id: "brotli",
    canonicalOp: "compression",
    category: "compression",
    labelEn: "Brotli",
    labelKo: "Brotli (br) 압축/해제",
    descEn: "Compress or decompress HTTP Brotli (br) payloads",
    descKo: "HTTP Brotli(br) 압축 및 압축 해제",
    keywords: ["br", "http", "compress", "압축", "브로틀리"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "compression",
      algorithm: "brotli",
      outputEncoding: "raw",
    }),
  },

  // 5. Web, JWT & Networking (7)
  {
    id: "jwt_decode",
    canonicalOp: "jwt_decode",
    category: "web",
    labelEn: "JWT Decode",
    labelKo: "JWT 디코드",
    descEn: "Decode JWT Base64URL header, payload JSON, and signature",
    descKo: "JWT 헤더, 페이로드 JSON 및 서명 분리 디코딩",
    keywords: ["jwt", "jws", "token", "bearer", "claims", "토큰"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "jwt_decode",
    }),
  },
  {
    id: "jwt_modify",
    canonicalOp: "jwt_modify",
    category: "web",
    labelEn: "JWT Modify / Sign",
    labelKo: "JWT 변조 / 재서명",
    descEn: "Forge alg:none token or re-sign HS256/384/512 JWT with payload patch",
    descKo: "alg:none 위조 또는 HS256/384/512 비밀키 재서명 및 클레임 변조",
    keywords: ["jwt", "none", "hs256", "forge", "tamper", "sign", "변조", "서명"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "crypto",
      format: "jwt_modify",
      jwtAlg: "none",
      jwtSecret: "",
      jwtPayload: "",
    }),
  },
  {
    id: "parse_url",
    canonicalOp: "parse_url",
    category: "web",
    labelEn: "Parse URL",
    labelKo: "URL 구문 분석",
    descEn: "Break down scheme, host, port, path, query parameters, and fragment",
    descKo: "URL을 스킴, 호스트, 포트, 경로, 쿼리 파라미터로 JSON 분해",
    keywords: ["uri", "query", "params", "host", "파싱", "분석"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "web",
      format: "parse_url",
    }),
  },
  {
    id: "parse_cookie",
    canonicalOp: "parse_cookie",
    category: "web",
    labelEn: "Parse Cookie",
    labelKo: "Cookie 구문 분석",
    descEn: "Parse Cookie and Set-Cookie headers with attributes into JSON",
    descKo: "Cookie 및 Set-Cookie 헤더와 보안 속성을 JSON으로 분석",
    keywords: ["cookie", "set-cookie", "session", "httponly", "samesite", "쿠키"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "web",
      format: "parse_cookie",
    }),
  },
  {
    id: "defang_url",
    canonicalOp: "defang_url",
    category: "web",
    labelEn: "Defang / Refang URL",
    labelKo: "URL 무해화 / 복원 (Defang)",
    descEn: "Convert http://evil.com to hxxp[://]evil[.]com and back for IOC sharing",
    descKo: "IOC 공유용 URL 무해화(Defang) 및 원본 복원(Refang)",
    keywords: ["ioc", "hxxp", "refang", "threat", "무해화", "디팽", "리팽"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "encode",
      format: "defang_url",
    }),
  },
  {
    id: "ip_convert",
    canonicalOp: "ip_convert",
    category: "web",
    labelEn: "IPv4 / CIDR Convert",
    labelKo: "IPv4 / CIDR 변환",
    descEn: "Convert IPv4 or CIDR into int32, hex, binary, mask, and subnet range",
    descKo: "IPv4 및 CIDR 표기를 정수, 16진수, 2진수, 서브넷 범위로 분석",
    keywords: ["ip", "ipv4", "cidr", "subnet", "netmask", "아이피", "서브넷"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "web",
      format: "ip_convert",
    }),
  },
  {
    id: "basic_auth",
    canonicalOp: "basic_auth",
    category: "web",
    labelEn: "HTTP Basic Auth",
    labelKo: "HTTP Basic 인증",
    descEn: "Encode user:pass into Authorization: Basic header or decode it",
    descKo: "Authorization: Basic 헤더 인코딩 및 user:pass 복원",
    keywords: ["authorization", "basic", "credentials", "header", "인증"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "basic_auth",
      mode: "header",
    }),
  },

  // 6. Extractors (6)
  {
    id: "extract_urls",
    canonicalOp: "extract_urls",
    category: "extractors",
    labelEn: "Extract URLs",
    labelKo: "URL 추출",
    descEn: "Extract unique HTTP and HTTPS URLs from unstructured text",
    descKo: "텍스트에서 중복 없는 HTTP/HTTPS URL 목록 추출",
    keywords: ["url", "http", "links", "ioc", "추출"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "extract",
      format: "extract_urls",
    }),
  },
  {
    id: "extract_ips",
    canonicalOp: "extract_ips",
    category: "extractors",
    labelEn: "Extract IPs",
    labelKo: "IP 주소 추출",
    descEn: "Extract unique IPv4 and IPv6 addresses from logs or payloads",
    descKo: "로그 및 페이로드에서 IPv4/IPv6 주소 추출",
    keywords: ["ip", "ipv4", "ipv6", "ioc", "아이피", "추출"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "extract",
      format: "extract_ips",
    }),
  },
  {
    id: "extract_emails",
    canonicalOp: "extract_emails",
    category: "extractors",
    labelEn: "Extract Emails",
    labelKo: "이메일 추출",
    descEn: "Extract unique email addresses from text",
    descKo: "텍스트에서 고유 이메일 주소 추출",
    keywords: ["email", "mail", "osint", "이메일", "추출"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "extract",
      format: "extract_emails",
    }),
  },
  {
    id: "extract_domains",
    canonicalOp: "extract_domains",
    category: "extractors",
    labelEn: "Extract Domains",
    labelKo: "도메인 추출",
    descEn: "Extract unique hostnames and FQDNs from text",
    descKo: "텍스트에서 고유 도메인 및 호스트명 추출",
    keywords: ["domain", "host", "fqdn", "ioc", "도메인", "추출"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "extract",
      format: "extract_domains",
    }),
  },
  {
    id: "extract_strings",
    canonicalOp: "extract_strings",
    category: "extractors",
    labelEn: "Extract Strings",
    labelKo: "문자열 추출 (strings)",
    descEn: "Extract printable ASCII strings above a minimum length",
    descKo: "지정 길이 이상의 출력 가능 ASCII 문자열 추출",
    keywords: ["strings", "ascii", "binary", "forensics", "문자열", "추출"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "extract",
      format: "extract_strings",
      minLen: 4,
    }),
  },
  {
    id: "regex_extract",
    canonicalOp: "regex_extract",
    category: "extractors",
    labelEn: "Regex Extract",
    labelKo: "정규식 추출",
    descEn: "Extract regex matches or capture group 1 with case/unique options",
    descKo: "정규식 패턴 또는 첫 번째 캡처 그룹 일치 항목 추출",
    keywords: ["regex", "regexp", "grep", "pattern", "정규식", "추출"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "extract",
      format: "regex_extract",
      pattern: "",
      caseSensitive: true,
      unique: false,
    }),
  },

  // 7. Text & Formatting (11)
  {
    id: "json_format",
    canonicalOp: "json_format",
    category: "text",
    labelEn: "JSON Format",
    labelKo: "JSON 정렬 / 축소",
    descEn: "Pretty-print or minify JSON documents",
    descKo: "JSON 문서를 보기 좋게 정렬하거나 한 줄로 축소",
    keywords: ["json", "pretty", "minify", "beautify", "정렬"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "format",
      format: "json_format",
      mode: "pretty",
    }),
  },
  {
    id: "json_path",
    canonicalOp: "json_path",
    category: "text",
    labelEn: "JSON Path Query",
    labelKo: "JSON Path 조회",
    descEn: "Query nested JSON fields with $.path[0].key or wildcards",
    descKo: "$.path[0].key 표현식으로 중첩 JSON 필드 값 추출",
    keywords: ["jsonpath", "jq", "query", "json", "조회"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "format",
      format: "json_path",
      path: "$",
    }),
  },
  {
    id: "xml_pretty",
    canonicalOp: "xml_pretty",
    category: "text",
    labelEn: "XML / HTML Pretty",
    labelKo: "XML / HTML 정렬",
    descEn: "Indent or minify XML, SOAP, SAML, and HTML markup",
    descKo: "XML, SOAP, SAML, HTML 마크업 들여쓰기 정렬 또는 축소",
    keywords: ["xml", "html", "soap", "saml", "minify", "pretty", "정렬"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "format",
      format: "xml_pretty",
      mode: "pretty",
    }),
  },
  {
    id: "convert_charset",
    canonicalOp: "convert_charset",
    category: "text",
    labelEn: "Convert Charset",
    labelKo: "문자 인코딩 변환 (한글/CJK)",
    descEn: "Transcode bytes between UTF-8, EUC-KR, CP949, Shift_JIS, GBK, UTF-16",
    descKo: "UTF-8, EUC-KR, CP949, Shift_JIS, GBK, UTF-16 간 문자셋 변환",
    keywords: ["charset", "euc-kr", "cp949", "utf-8", "shift_jis", "gbk", "한글", "문자셋"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "format",
      format: "convert_charset",
      fromCharset: "EUC-KR",
      toCharset: "UTF-8",
    }),
  },
  {
    id: "string_escape",
    canonicalOp: "string_escape",
    category: "text",
    labelEn: "String Escape",
    labelKo: "문자열 이스케이프",
    descEn: "Escape or unescape JavaScript, JSON, and Unicode string literals",
    descKo: "JavaScript/JSON 문자열 이스케이프 및 언이스케이프",
    keywords: ["escape", "unescape", "json", "javascript", "이스케이프"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "string_escape",
      mode: "javascript",
    }),
  },
  {
    id: "reverse",
    canonicalOp: "reverse",
    category: "text",
    labelEn: "Reverse",
    labelKo: "순서 뒤집기",
    descEn: "Reverse characters, raw bytes, or line order",
    descKo: "문자, 바이트, 또는 줄 순서를 역순으로 뒤집기",
    keywords: ["invert", "flip", "backwards", "역순", "뒤집기"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "transform",
      format: "reverse",
      mode: "chars",
    }),
  },
  {
    id: "case_transform",
    canonicalOp: "case_transform",
    category: "text",
    labelEn: "Case Transform",
    labelKo: "대소문자 / 표기 변환",
    descEn: "Convert to UPPER, lower, Title, camelCase, snake_case, kebab-case, or sWAP",
    descKo: "대문자, 소문자, Title, camelCase, snake_case, kebab-case 변환",
    keywords: ["upper", "lower", "camel", "snake", "kebab", "title", "대소문자"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "transform",
      format: "case_transform",
      mode: "upper",
    }),
  },
  {
    id: "find_replace",
    canonicalOp: "find_replace",
    category: "text",
    labelEn: "Find / Replace",
    labelKo: "찾기 / 치환",
    descEn: "Replace literal substrings or regular expression patterns",
    descKo: "문자열 또는 정규식 패턴 검색 및 일괄 치환",
    keywords: ["replace", "substitute", "sed", "regex", "치환", "바꾸기"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "transform",
      format: "find_replace",
      find: "",
      replace: "",
      isRegex: false,
      caseSensitive: true,
    }),
  },
  {
    id: "split_join",
    canonicalOp: "split_join",
    category: "text",
    labelEn: "Split / Join",
    labelKo: "분할 / 결합",
    descEn: "Split text on a delimiter (supports \\n, \\t) and rejoin with another",
    descKo: "지정 구분자(\\n, \\t 지원)로 분할 후 새 구분자로 재결합",
    keywords: ["split", "join", "delimiter", "csv", "lines", "분할", "결합"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "transform",
      format: "split_join",
      splitDelim: ",",
      joinDelim: "\\n",
    }),
  },
  {
    id: "sort_unique",
    canonicalOp: "sort_unique",
    category: "text",
    labelEn: "Sort / Unique / Count",
    labelKo: "정렬 / 중복 제거 / 카운트",
    descEn: "Sort lines ascending/descending, deduplicate, or count lines/words/chars",
    descKo: "줄 정렬(오름/내림), 중복 제거, 줄/단어/문자 수 집계",
    keywords: ["sort", "unique", "dedupe", "count", "wc", "정렬", "중복", "카운트"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "transform",
      format: "sort_unique",
      mode: "sort_asc",
    }),
  },
  {
    id: "slice",
    canonicalOp: "slice",
    category: "text",
    labelEn: "Take / Drop Slice",
    labelKo: "슬라이스 (자르기)",
    descEn: "Slice characters, bytes, or lines by start offset (negative for tail) and length",
    descKo: "시작 위치(음수 시 끝 기준)와 길이로 문자/바이트/줄 잘라내기",
    keywords: ["slice", "substring", "head", "tail", "drop", "take", "자르기"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "transform",
      format: "slice",
      start: 0,
      length: undefined,
      unit: "chars",
    }),
  },

  // 8. Date, Base & Forensics (4)
  {
    id: "unix_timestamp",
    canonicalOp: "unix_timestamp",
    category: "forensics",
    labelEn: "Unix Timestamp",
    labelKo: "유닉스 타임스탬프",
    descEn: "Convert Unix seconds/ms to ISO 8601 UTC + Local + Relative and back",
    descKo: "유닉스 초/밀리초와 ISO 8601 UTC/로컬 시각 상호 변환",
    keywords: ["epoch", "time", "date", "iso", "utc", "시간", "날짜", "타임스탬프"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "decode",
      format: "unix_timestamp",
      mode: "to_iso",
    }),
  },
  {
    id: "number_base",
    canonicalOp: "number_base",
    category: "forensics",
    labelEn: "Number Base (2..36)",
    labelKo: "진법 변환 (2..36진수)",
    descEn: "Convert integers between any source and target radix from 2 to 36",
    descKo: "2진수부터 36진수까지 임의 기수 간 정수 변환",
    keywords: ["radix", "base", "decimal", "hex", "binary", "octal", "진법", "진수"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "encode",
      format: "number_base",
      mode: "dec_to_hex",
      fromRadix: 10,
      toRadix: 16,
      params: { fromBase: "10", toBase: "16" },
    }),
  },
  {
    id: "file_magic",
    canonicalOp: "file_magic",
    category: "forensics",
    labelEn: "File Magic Detect",
    labelKo: "파일 매직 시그니처 탐지",
    descEn: "Identify binary headers, PEM certificates, archives, and structured formats",
    descKo: "바이너리 헤더, PEM, 압축 파일, 실행 파일 시그니처 식별",
    keywords: ["magic", "signature", "header", "mime", "png", "pdf", "elf", "포렌식", "매직"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "forensics",
      format: "file_magic",
    }),
  },
  {
    id: "byte_frequency",
    canonicalOp: "byte_frequency",
    category: "forensics",
    labelEn: "Byte Frequency & Entropy",
    labelKo: "바이트 빈도 / 엔트로피",
    descEn: "Analyze byte distribution histogram, unique byte count, and Shannon entropy",
    descKo: "바이트 분포 히스토그램, 고유 바이트 수, 섀넌 엔트로피 분석",
    keywords: ["entropy", "histogram", "frequency", "shannon", "엔트로피", "빈도", "포렌식"],
    createStep: () => ({
      id: makeStepId(),
      enabled: true,
      kind: "forensics",
      format: "byte_frequency",
    }),
  },
];

const BUILTIN_TEMPLATES: RecipeLibraryEntry[] = [
  {
    id: "tpl-jwt-alg-none",
    name: "JWT alg: none",
    nameKo: "JWT alg: none 서명 제거",
    description: "Strip JWT signature and set header alg to none with admin role patch",
    descriptionKo: "JWT 서명을 제거하고 헤더 alg를 none으로 변조합니다.",
    kind: "template",
    steps: [
      {
        enabled: true,
        kind: "crypto",
        format: "jwt_modify",
        jwtAlg: "none",
        jwtPayload: '{"role":"admin"}',
      },
    ],
  },
  {
    id: "tpl-jwt-hs256-weak",
    name: "JWT HS256 Sign",
    nameKo: "JWT HS256 재서명 (약한 비밀키)",
    description: "Re-sign JWT payload using HS256 with a shared secret",
    descriptionKo: "지정된 공유 비밀키로 HS256 JWT 서명을 다시 생성합니다.",
    kind: "template",
    steps: [
      {
        enabled: true,
        kind: "crypto",
        format: "jwt_modify",
        jwtAlg: "HS256",
        jwtSecret: "secret",
        jwtPayload: '{"role":"admin"}',
      },
    ],
  },
  {
    id: "tpl-xor-single-byte-brute",
    name: "XOR Single-Byte Brute",
    nameKo: "XOR 단일 바이트 브루트포스",
    description: "Score all 256 single-byte XOR keys against hex-encoded ciphertext",
    descriptionKo: "16진수 암호문에 대해 256개 단일 바이트 XOR 키를 전수 분석합니다.",
    kind: "template",
    steps: [
      {
        enabled: true,
        kind: "crypto",
        format: "xor_brute",
        encoding: "hex",
        crib: "",
      },
    ],
  },
  {
    id: "tpl-b64-gzip-decompress",
    name: "Base64 → Gzip Decompress",
    nameKo: "Base64 → Gzip 압축 해제",
    description: "Decode Base64 envelope and inflate Gzip payload",
    descriptionKo: "Base64를 디코딩한 뒤 Gzip 압축 페이로드를 해제합니다.",
    kind: "template",
    steps: [
      { enabled: true, kind: "decode", format: "base64", alphabet: "standard" },
      { enabled: true, kind: "decode", format: "compression", algorithm: "gzip" },
    ],
  },
  {
    id: "tpl-defang-extract-urls",
    name: "Defang → Extract URLs",
    nameKo: "URL 복원(Refang) → URL 추출",
    description: "Refang obfuscated IOC URLs (hxxp, [.]) and extract unique links",
    descriptionKo: "무해화된 IOC URL을 복원한 뒤 고유 URL 목록을 추출합니다.",
    kind: "template",
    steps: [
      { enabled: true, kind: "decode", format: "defang_url" },
      { enabled: true, kind: "extract", format: "extract_urls" },
    ],
  },
  {
    id: "tpl-punycode-idna",
    name: "Punycode IDNA Decode",
    nameKo: "Punycode 한글 도메인 복원",
    description: "Decode xn-- internationalized domain names into readable Unicode",
    descriptionKo: "xn-- 형태의 국제화 도메인을 읽을 수 있는 한글/유니코드로 변환합니다.",
    kind: "template",
    steps: [{ enabled: true, kind: "decode", format: "punycode", mode: "idna" }],
  },
  {
    id: "tpl-euckr-utf8",
    name: "EUC-KR → UTF-8",
    nameKo: "EUC-KR → UTF-8 한글 변환",
    description: "Transcode Korean EUC-KR byte streams into UTF-8",
    descriptionKo: "레거시 한국어 EUC-KR 바이트 스트림을 UTF-8로 변환합니다.",
    kind: "template",
    steps: [
      {
        enabled: true,
        kind: "format",
        format: "convert_charset",
        fromCharset: "EUC-KR",
        toCharset: "UTF-8",
      },
    ],
  },
  {
    id: "tpl-extract-ips-domains",
    name: "Extract All IPs & Domains",
    nameKo: "전체 IP 및 도메인 추출 + 정렬",
    description: "Extract deduplicated IPv4 addresses and FQDNs, then sort ascending",
    descriptionKo: "로그에서 중복 없는 IPv4 주소와 도메인을 추출해 오름차순 정렬합니다.",
    kind: "template",
    steps: [
      {
        enabled: true,
        kind: "extract",
        format: "regex_extract",
        pattern: "(?:\\d{1,3}\\.){3}\\d{1,3}|(?:[a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,24}",
        caseSensitive: false,
        unique: true,
      },
      {
        enabled: true,
        kind: "transform",
        format: "sort_unique",
        mode: "sort_asc",
      },
    ],
  },
  {
    id: "tpl-file-magic-entropy",
    name: "File Magic + Byte Entropy",
    nameKo: "파일 매직 탐지 + 바이트 엔트로피",
    description: "Identify file signature and entropy; enable step 2 for full byte histogram",
    descriptionKo: "파일 헤더 시그니처와 엔트로피를 식별합니다. 2단계를 켜면 바이트 히스토그램을 표시합니다.",
    kind: "template",
    steps: [
      { enabled: true, kind: "forensics", format: "file_magic" },
      { enabled: false, kind: "forensics", format: "byte_frequency" },
    ],
  },
  {
    id: "tpl-b64url-json-pretty",
    name: "Base64URL → JSON Pretty",
    nameKo: "Base64URL → JSON 정렬",
    description: "Decode URL-safe Base64 token segment and pretty-print JSON",
    descriptionKo: "URL-safe Base64 토큰 세그먼트를 디코딩하고 JSON으로 정렬합니다.",
    kind: "template",
    steps: [
      { enabled: true, kind: "decode", format: "base64", alphabet: "base64url" },
      { enabled: true, kind: "format", format: "json_format", mode: "pretty" },
    ],
  },
  {
    id: "tpl-url-double-encode",
    name: "URL Double Encode",
    nameKo: "URL 이중 인코딩 (WAF 우회)",
    description: "Apply two passes of URL percent-encoding for WAF bypass testing",
    descriptionKo: "WAF 우회 테스트를 위해 URL 퍼센트 인코딩을 2회 중첩 적용합니다.",
    kind: "template",
    steps: [
      { enabled: true, kind: "encode", format: "url", mode: "key", plusAsSpace: false },
      { enabled: true, kind: "encode", format: "url", mode: "all", plusAsSpace: false },
    ],
  },
  {
    id: "tpl-html-xss-bypass",
    name: "HTML Entity XSS Bypass",
    nameKo: "HTML 16진 엔티티 XSS 인코딩",
    description: "Encode payload characters as hexadecimal HTML entities",
    descriptionKo: "페이로드 문자를 16진수 HTML 엔티티(&#xNN;)로 인코딩합니다.",
    kind: "template",
    steps: [{ enabled: true, kind: "encode", format: "html", mode: "hex" }],
  },
  {
    id: "tpl-invisible-unicode",
    name: "Invisible Unicode Prompt Hide",
    nameKo: "비가시 유니코드 프롬프트 은닉",
    description: "Hide ASCII text inside Unicode Tag characters with wrapper tags",
    descriptionKo: "ASCII 텍스트를 비가시 유니코드 태그 문자로 변환합니다.",
    kind: "template",
    steps: [
      {
        enabled: true,
        kind: "encode",
        format: "invisible_unicode",
        wrapTags: true,
      },
    ],
  },
  {
    id: "tpl-aes-256-cbc-decrypt",
    name: "AES-256-CBC Decrypt",
    nameKo: "AES-256-CBC 복호화",
    description: "Decrypt Base64 ciphertext with AES-256-CBC and 16-byte hex IV",
    descriptionKo: "16바이트 IV와 32바이트 키로 Base64 AES-256-CBC 암호문을 복호화합니다.",
    kind: "template",
    steps: [
      {
        enabled: true,
        kind: "decode",
        format: "aes",
        mode: "cbc",
        key: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        iv: "00000000000000000000000000000000",
        encoding: "base64",
        alphabet: "base64",
      },
    ],
  },
];

const SAVED_RECIPES_KEY = "rustsuite.decoder.saved-recipes.v2";

function loadSavedRecipes(): RecipeLibraryEntry[] {
  try {
    const raw = window.localStorage.getItem(SAVED_RECIPES_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (r): r is RecipeLibraryEntry =>
        Boolean(r && typeof r.id === "string" && typeof r.name === "string" && Array.isArray(r.steps)),
    );
  } catch {
    return [];
  }
}

function persistSavedRecipes(recipes: RecipeLibraryEntry[]) {
  try {
    window.localStorage.setItem(SAVED_RECIPES_KEY, JSON.stringify(recipes));
  } catch {
    /* localStorage unavailable */
  }
}

function resolveCanonicalOp(step: DecoderStep): CanonicalOpId {
  const raw = (step.op || step.format || "").trim().toLowerCase().replace(/[-\s]+/g, "_");
  switch (raw) {
    case "base64":
    case "base64url":
    case "base64_url":
    case "to_base64":
    case "from_base64":
      return "base64";
    case "base32":
    case "to_base32":
    case "from_base32":
      return "base32";
    case "base58":
    case "to_base58":
    case "from_base58":
      return "base58";
    case "base85":
    case "ascii85":
    case "rfc1924":
    case "to_base85":
    case "from_base85":
      return "base85";
    case "ascii_hex":
    case "hex":
    case "to_hex":
    case "from_hex":
      return "ascii_hex";
    case "binary":
    case "to_binary":
    case "from_binary":
      return "binary";
    case "octal":
    case "to_octal":
    case "from_octal":
      return "octal";
    case "decimal":
    case "to_decimal":
    case "from_decimal":
    case "charcode":
      return "decimal";
    case "url":
    case "url_encode":
    case "url_decode":
    case "url_(euc_kr)":
      return "url";
    case "html":
    case "html_entity":
    case "html_entities":
      return "html";
    case "unicode_escape":
    case "escape_unicode":
    case "unescape_unicode":
      return "unicode_escape";
    case "punycode":
    case "idna":
    case "to_punycode":
    case "from_punycode":
      return "punycode";
    case "invisible_unicode":
    case "unicode_tags":
      return "invisible_unicode";
    case "morse_code":
    case "morse":
    case "to_morse":
    case "from_morse":
      return "morse_code";
    case "xor":
      return "xor";
    case "xor_brute":
    case "xor_brute_force":
    case "xor_bruteforce":
      return "xor_brute";
    case "rot13":
      return "rot13";
    case "rot47":
      return "rot47";
    case "caesar":
    case "caesar_cipher":
      return "caesar";
    case "atbash":
    case "atbash_cipher":
      return "atbash";
    case "vigenere":
    case "vigenere_cipher":
      return "vigenere";
    case "rail_fence":
    case "rail_fence_cipher":
    case "railfence":
      return "rail_fence";
    case "aes":
    case "aes_encrypt":
    case "aes_decrypt":
      return "aes";
    case "rc4":
    case "arc4":
      return "rc4";
    case "hmac":
      return "hmac";
    case "crc32":
    case "crc_32":
      return "crc32";
    case "adler32":
    case "adler_32":
      return "adler32";
    case "fnv1a":
    case "fnv_1a":
    case "fnv1a_32":
    case "fnv1a_64":
      return "fnv1a";
    case "pbkdf2":
    case "pbkdf2_sha256":
    case "pbkdf2_hmac_sha256":
      return "pbkdf2";
    case "hash":
    case "md5":
    case "sha1":
    case "sha_1":
    case "sha224":
    case "sha_224":
    case "sha256":
    case "sha_256":
    case "sha384":
    case "sha_384":
    case "sha512":
    case "sha_512":
      return "hash";
    case "compression":
    case "gzip":
    case "zlib":
    case "deflate":
    case "raw_deflate":
    case "brotli":
      return "compression";
    case "jwt_decode":
      return "jwt_decode";
    case "jwt_modify":
      return "jwt_modify";
    case "jwt":
      return step.kind === "decode" ? "jwt_decode" : "jwt_modify";
    case "parse_url":
    case "url_parse":
      return "parse_url";
    case "parse_cookie":
    case "cookie_parse":
    case "parse_cookies":
      return "parse_cookie";
    case "defang_url":
    case "defang":
    case "refang":
    case "refang_url":
      return "defang_url";
    case "ip_convert":
    case "ip":
    case "cidr":
    case "parse_ip":
    case "ipv4":
      return "ip_convert";
    case "basic_auth":
    case "http_basic_auth":
      return "basic_auth";
    case "extract_urls":
    case "urls":
      return "extract_urls";
    case "extract_ips":
    case "extract_ip_addresses":
    case "ips":
      return "extract_ips";
    case "extract_emails":
    case "extract_email_addresses":
    case "emails":
      return "extract_emails";
    case "extract_domains":
    case "domains":
      return "extract_domains";
    case "extract_strings":
    case "strings":
      return "extract_strings";
    case "regex_extract":
    case "regex":
    case "regular_expression":
      return "regex_extract";
    case "json_format":
    case "json_pretty":
    case "json_minify":
    case "json":
      return "json_format";
    case "json_path":
    case "jsonpath":
    case "json_query":
      return "json_path";
    case "xml_pretty":
    case "xml_format":
    case "xml_minify":
    case "xml":
    case "html_pretty":
      return "xml_pretty";
    case "convert_charset":
    case "charset":
    case "euc_kr":
    case "cp949":
    case "shift_jis":
    case "gbk":
    case "gb18030":
    case "big5":
    case "euc_jp":
    case "utf_16le":
    case "utf_16be":
      return "convert_charset";
    case "string_escape":
    case "unicode":
      return "string_escape";
    case "reverse":
      return "reverse";
    case "case_transform":
    case "change_case":
    case "case":
    case "to_upper_case":
    case "to_lower_case":
      return "case_transform";
    case "find_replace":
    case "replace":
    case "find_and_replace":
      return "find_replace";
    case "split_join":
    case "split":
    case "join":
      return "split_join";
    case "sort_unique":
    case "sort":
    case "unique":
    case "count":
      return "sort_unique";
    case "slice":
    case "substring":
    case "head_tail":
      return "slice";
    case "unix_timestamp":
    case "timestamp":
    case "from_unix_timestamp":
    case "to_unix_timestamp":
      return "unix_timestamp";
    case "number_base":
    case "to_base":
    case "from_base":
    case "radix":
      return "number_base";
    case "file_magic":
    case "detect_file_type":
    case "magic":
    case "file_type":
      return "file_magic";
    case "byte_frequency":
    case "frequency":
    case "entropy":
    case "byte_histogram":
      return "byte_frequency";
    default:
      if (step.kind === "hash") return "hash";
      return "url";
  }
}

function getNumberBasePair(step: DecoderStep): { fromRadix: number; toRadix: number } {
  if (typeof step.fromRadix === "number" && typeof step.toRadix === "number") {
    return {
      fromRadix: Math.min(36, Math.max(2, Math.trunc(step.fromRadix))),
      toRadix: Math.min(36, Math.max(2, Math.trunc(step.toRadix))),
    };
  }
  const pf = typeof step.params?.fromBase === "string" ? Number.parseInt(step.params.fromBase, 10) : NaN;
  const pt = typeof step.params?.toBase === "string" ? Number.parseInt(step.params.toBase, 10) : NaN;
  if (!Number.isNaN(pf) && !Number.isNaN(pt)) {
    return {
      fromRadix: Math.min(36, Math.max(2, pf)),
      toRadix: Math.min(36, Math.max(2, pt)),
    };
  }
  const mode = (step.mode || "").toLowerCase();
  switch (mode) {
    case "dec_to_hex":
      return { fromRadix: 10, toRadix: 16 };
    case "hex_to_dec":
      return { fromRadix: 16, toRadix: 10 };
    case "dec_to_bin":
      return { fromRadix: 10, toRadix: 2 };
    case "bin_to_dec":
      return { fromRadix: 2, toRadix: 10 };
    case "dec_to_oct":
      return { fromRadix: 10, toRadix: 8 };
    case "oct_to_dec":
      return { fromRadix: 8, toRadix: 10 };
    default:
      return step.kind === "decode"
        ? { fromRadix: step.radix ?? 16, toRadix: 10 }
        : { fromRadix: 10, toRadix: step.radix ?? 16 };
  }
}

function radixLabel(radix: number, isKo: boolean): string {
  if (radix === 2) return isKo ? "2 (2진수)" : "2 (Binary)";
  if (radix === 8) return isKo ? "8 (8진수)" : "8 (Octal)";
  if (radix === 10) return isKo ? "10 (10진수)" : "10 (Decimal)";
  if (radix === 16) return isKo ? "16 (16진수)" : "16 (Hex)";
  if (radix === 32) return "32 (Base32)";
  if (radix === 36) return "36 (Base36)";
  return isKo ? `${radix}진수` : `Base ${radix}`;
}

function radixShort(radix: number): string {
  if (radix === 2) return "Bin(2)";
  if (radix === 8) return "Oct(8)";
  if (radix === 10) return "Dec(10)";
  if (radix === 16) return "Hex(16)";
  return `Base${radix}`;
}

function numberBaseToMode(fromRadix: number, toRadix: number): string {
  if (fromRadix === 10 && toRadix === 16) return "dec_to_hex";
  if (fromRadix === 16 && toRadix === 10) return "hex_to_dec";
  if (fromRadix === 10 && toRadix === 2) return "dec_to_bin";
  if (fromRadix === 2 && toRadix === 10) return "bin_to_dec";
  if (fromRadix === 10 && toRadix === 8) return "dec_to_oct";
  if (fromRadix === 8 && toRadix === 10) return "oct_to_dec";
  return `${fromRadix}_to_${toRadix}`;
}

function normalizeStepForUi(step: DecoderStep): DecoderStep {
  const op = resolveCanonicalOp(step);
  const normFmt = (step.op || step.format || "").trim().toLowerCase().replace(/[-\s]+/g, "_");

  if (op === "base64") {
    return {
      ...step,
      format: "base64",
      alphabet: step.alphabet || (normFmt.includes("url") ? "base64url" : "standard"),
    };
  }
  if (op === "base85") {
    return {
      ...step,
      format: "base85",
      alphabet: step.alphabet || (normFmt === "rfc1924" ? "rfc1924" : "ascii85"),
    };
  }
  if (op === "ascii_hex") {
    let delim = step.delimiter;
    if (!delim) {
      if (step.mode === "spaced") delim = "space";
      else if (step.mode === "compact") delim = "none";
      else delim = step.mode || "none";
    }
    return { ...step, format: "ascii_hex", delimiter: delim };
  }
  if (op === "compression") {
    const alg = step.algorithm || (normFmt !== "compression" ? normFmt : "gzip");
    return {
      ...step,
      format: "compression",
      algorithm: alg === "deflate" ? "raw_deflate" : alg,
    };
  }
  if (op === "hash") {
    const alg = step.algorithm || (normFmt !== "hash" ? step.format.toUpperCase() : "SHA-256");
    return { ...step, kind: "hash", format: "hash", algorithm: alg };
  }
  if (op === "fnv1a") {
    const bits = step.bits ? String(step.bits) : normFmt === "fnv1a_64" ? "64" : "32";
    return { ...step, kind: "hash", format: "fnv1a", bits };
  }
  if (op === "convert_charset") {
    if (normFmt !== "convert_charset" && normFmt !== "charset") {
      return {
        ...step,
        kind: "format",
        format: "convert_charset",
        fromCharset: step.kind === "decode" ? step.format : "UTF-8",
        toCharset: step.kind === "decode" ? "UTF-8" : step.format,
      };
    }
    return {
      ...step,
      kind: "format",
      format: "convert_charset",
      fromCharset: step.fromCharset || "UTF-8",
      toCharset: step.toCharset || "UTF-8",
    };
  }
  if (op === "json_format") {
    const mode =
      step.mode || (normFmt === "json_minify" || step.kind === "encode" ? "minify" : "pretty");
    return { ...step, kind: "format", format: "json_format", mode };
  }
  if (op === "xml_pretty") {
    const mode =
      step.mode || (normFmt === "xml_minify" || step.kind === "encode" ? "minify" : "pretty");
    return { ...step, kind: "format", format: "xml_pretty", mode };
  }
  if (op === "aes") {
    const enc = (step.encoding || step.alphabet || "base64").toLowerCase();
    return { ...step, format: "aes", encoding: enc, alphabet: enc };
  }
  if (op === "number_base") {
    const { fromRadix, toRadix } = getNumberBasePair(step);
    return {
      ...step,
      format: "number_base",
      fromRadix,
      toRadix,
      mode: numberBaseToMode(fromRadix, toRadix),
    };
  }
  if (op === "defang_url") {
    const kind =
      normFmt === "refang" || normFmt === "refang_url"
        ? "decode"
        : normFmt === "defang"
          ? "encode"
          : step.kind === "decode"
            ? "decode"
            : "encode";
    return { ...step, kind, format: "defang_url" };
  }
  return { ...step, format: op };
}

function getOpTitle(op: CanonicalOpId, step: DecoderStep, isKo: boolean): string {
  if (op === "compression") {
    const alg = (step.algorithm || "gzip").toLowerCase();
    const spec = PALETTE_ITEMS.find((p) => p.id === alg);
    if (spec) return isKo ? spec.labelKo : spec.labelEn;
    return isKo ? "압축" : "Compression";
  }
  const spec = PALETTE_ITEMS.find((p) => p.canonicalOp === op);
  if (spec) return isKo ? spec.labelKo : spec.labelEn;
  return step.format;
}

function describeStepHeader(step: DecoderStep, isKo: boolean): { title: string; summary: string } {
  const norm = normalizeStepForUi(step);
  const op = resolveCanonicalOp(norm);
  const title = getOpTitle(op, norm, isKo);
  const dirLabel = norm.kind === "encode" ? (isKo ? "인코드" : "Encode") : isKo ? "디코드" : "Decode";

  switch (op) {
    case "base64": {
      const alpha = (norm.alphabet || "standard").toLowerCase().includes("url")
        ? "Base64URL"
        : isKo
          ? "표준"
          : "Standard";
      return { title, summary: `${dirLabel}, ${alpha}` };
    }
    case "base32":
      return {
        title,
        summary:
          norm.kind === "encode" && norm.padding === false
            ? `${dirLabel}, ${isKo ? "패딩 없음" : "No pad"}`
            : dirLabel,
      };
    case "base58":
      return { title, summary: dirLabel };
    case "base85": {
      const alpha = (norm.alphabet || "ascii85").toLowerCase().includes("1924")
        ? "RFC 1924"
        : "ASCII85";
      return { title, summary: `${dirLabel}, ${alpha}` };
    }
    case "ascii_hex": {
      const d = norm.delimiter || "none";
      return {
        title,
        summary: norm.kind === "encode" && d !== "none" ? `${dirLabel}, ${d}` : dirLabel,
      };
    }
    case "binary":
    case "octal":
    case "decimal":
      return {
        title,
        summary:
          norm.kind === "encode" && norm.delimiter
            ? `${dirLabel}, ${norm.delimiter}`
            : dirLabel,
      };
    case "url": {
      if (norm.kind === "decode") {
        return {
          title,
          summary:
            norm.plusAsSpace === false
              ? dirLabel
              : `${dirLabel}, ${isKo ? "+를 공백으로" : "+ as space"}`,
        };
      }
      const modeMap: Record<string, string> = {
        key: isKo ? "주요 문자" : "Key chars",
        all: isKo ? "전체 바이트" : "All bytes",
        unicode: "Unicode %u",
      };
      return { title, summary: `${dirLabel}, ${modeMap[norm.mode || "key"] ?? "Key"}` };
    }
    case "html": {
      if (norm.kind === "decode") return { title, summary: dirLabel };
      const modeMap: Record<string, string> = {
        key: isKo ? "주요 문자" : "Key chars",
        all: isKo ? "전체 문자" : "All chars",
        numeric: isKo ? "10진수" : "Numeric",
        hex: "Hex",
      };
      return { title, summary: `${dirLabel}, ${modeMap[norm.mode || "key"] ?? "Key"}` };
    }
    case "unicode_escape": {
      if (norm.kind === "decode") return { title, summary: dirLabel };
      const modeMap: Record<string, string> = {
        utf16: "\\uXXXX",
        non_ascii: isKo ? "비ASCII" : "Non-ASCII",
        braces: "\\u{X}",
        percent: "%uXXXX",
        hex: "\\xNN",
      };
      return { title, summary: `${dirLabel}, ${modeMap[norm.mode || "utf16"] ?? "\\uXXXX"}` };
    }
    case "punycode":
      return {
        title,
        summary: `${dirLabel}, ${(norm.mode || "idna") === "raw" ? "Raw" : "IDNA"}`,
      };
    case "invisible_unicode":
      return {
        title,
        summary:
          norm.kind === "encode" && norm.wrapTags
            ? `${dirLabel}, ${isKo ? "태그 감싸기" : "Wrapped"}`
            : dirLabel,
      };
    case "morse_code":
      return { title, summary: dirLabel };
    case "xor":
      return {
        title,
        summary: norm.key
          ? `${isKo ? "키" : "Key"}: ${norm.key.slice(0, 12)}`
          : isKo
            ? "키 미입력"
            : "No key",
      };
    case "xor_brute":
      return {
        title,
        summary: norm.crib
          ? `${(norm.encoding || "raw").toUpperCase()}, crib`
          : `${(norm.encoding || "raw").toUpperCase()}, 0x00..0xFF`,
      };
    case "rot13":
      return { title, summary: `Shift ${norm.shift ?? 13}` };
    case "rot47":
    case "atbash":
      return { title, summary: isKo ? "대칭 치환" : "Self-inverse" };
    case "caesar":
      return { title, summary: `${dirLabel}, +${norm.shift ?? 3}` };
    case "vigenere":
      return {
        title,
        summary: `${dirLabel}${norm.key ? `, ${norm.key.slice(0, 10)}` : ""}`,
      };
    case "rail_fence":
      return {
        title,
        summary: `${dirLabel}, ${norm.rails ?? 3} ${isKo ? "레일" : "rails"}`,
      };
    case "aes": {
      const action = norm.kind === "encode" ? (isKo ? "암호화" : "Encrypt") : isKo ? "복호화" : "Decrypt";
      return { title, summary: `${action}, ${(norm.mode || "cbc").toUpperCase()}` };
    }
    case "rc4": {
      const action = norm.kind === "encode" ? (isKo ? "암호화" : "Encrypt") : isKo ? "복호화" : "Decrypt";
      return { title, summary: `${action}, ${(norm.outputEncoding || "hex").toUpperCase()}` };
    }
    case "hash":
      return { title, summary: norm.algorithm || "SHA-256" };
    case "hmac":
      return { title, summary: `${norm.algorithm || "SHA-256"}, ${(norm.mode || "hex").toUpperCase()}` };
    case "crc32":
      return { title, summary: "IEEE 32-bit" };
    case "adler32":
      return { title, summary: "32-bit" };
    case "fnv1a":
      return { title, summary: `${norm.bits ?? "32"}-bit` };
    case "pbkdf2":
      return {
        title,
        summary: `${(norm.iterations ?? 10000).toLocaleString()} iters, ${norm.keyLen ?? 32} B`,
      };
    case "compression": {
      const action = norm.kind === "encode" ? (isKo ? "압축" : "Compress") : isKo ? "해제" : "Decompress";
      const algMap: Record<string, string> = {
        gzip: "Gzip",
        zlib: "Zlib",
        raw_deflate: "Raw DEFLATE",
        brotli: "Brotli",
      };
      return {
        title,
        summary: `${action}, ${algMap[(norm.algorithm || "gzip").toLowerCase()] ?? "Gzip"}`,
      };
    }
    case "jwt_decode":
      return { title, summary: isKo ? "헤더 + 페이로드" : "Header + Payload" };
    case "jwt_modify": {
      const alg = norm.jwtAlg || "none";
      return { title, summary: alg.toLowerCase() === "none" ? "alg: none" : `Sign ${alg}` };
    }
    case "parse_url":
    case "parse_cookie":
    case "ip_convert":
      return { title, summary: "JSON" };
    case "defang_url":
      return {
        title,
        summary: norm.kind === "decode" ? (isKo ? "복원 (Refang)" : "Refang") : isKo ? "무해화 (Defang)" : "Defang",
      };
    case "basic_auth":
      return { title, summary: dirLabel };
    case "extract_urls":
    case "extract_ips":
    case "extract_emails":
    case "extract_domains":
      return { title, summary: isKo ? "고유 항목 추출" : "Unique matches" };
    case "extract_strings":
      return { title, summary: `min ${norm.minLen ?? 4}` };
    case "regex_extract":
      return {
        title,
        summary: norm.pattern ? `/${norm.pattern.slice(0, 14)}/` : isKo ? "패턴 미입력" : "No pattern",
      };
    case "json_format":
    case "xml_pretty":
      return {
        title,
        summary:
          (norm.mode || "pretty") === "minify"
            ? isKo
              ? "축소"
              : "Minify"
            : isKo
              ? "정렬"
              : "Pretty",
      };
    case "json_path":
      return { title, summary: norm.path || "$" };
    case "convert_charset":
      return { title, summary: `${norm.fromCharset || "UTF-8"} → ${norm.toCharset || "UTF-8"}` };
    case "string_escape": {
      const m = norm.mode || "javascript";
      const ml = m === "unicode_all" ? "\\uXXXX" : m === "json" ? "JSON" : "JS";
      return { title, summary: norm.kind === "decode" ? dirLabel : `${dirLabel}, ${ml}` };
    }
    case "reverse": {
      const m = norm.mode || "chars";
      const ml = m === "bytes" ? (isKo ? "바이트" : "Bytes") : m === "lines" ? (isKo ? "줄" : "Lines") : isKo ? "문자" : "Chars";
      return { title, summary: ml };
    }
    case "case_transform":
      return { title, summary: (norm.mode || "upper").toUpperCase() };
    case "find_replace":
      return {
        title,
        summary: norm.find ? `"${norm.find.slice(0, 10)}" → "${(norm.replace ?? "").slice(0, 10)}"` : isKo ? "대기" : "Idle",
      };
    case "split_join":
      return { title, summary: `"${norm.splitDelim ?? ","}" → "${norm.joinDelim ?? "\\n"}"` };
    case "sort_unique":
      return { title, summary: (norm.mode || "sort_asc").replace("_", " ") };
    case "slice":
      return {
        title,
        summary: `[${norm.start ?? 0}:${norm.length !== undefined ? norm.length : "end"}] ${norm.unit || "chars"}`,
      };
    case "unix_timestamp": {
      const mode = norm.mode || "to_iso";
      const toUnix = norm.kind === "encode" || mode === "to_unix" || mode === "to_unix_ms";
      return {
        title,
        summary: toUnix
          ? mode === "to_unix_ms"
            ? "ISO → ms"
            : "ISO → sec"
          : "Unix → ISO 8601",
      };
    }
    case "number_base": {
      const { fromRadix, toRadix } = getNumberBasePair(norm);
      return { title, summary: `${radixShort(fromRadix)} → ${radixShort(toRadix)}` };
    }
    case "file_magic":
      return { title, summary: isKo ? "시그니처 식별" : "Signature" };
    case "byte_frequency":
      return { title, summary: isKo ? "분포 / 엔트로피" : "Histogram" };
  }
}

function reverseStep(step: DecoderStep): DecoderStep {
  const norm = normalizeStepForUi(step);
  const op = resolveCanonicalOp(norm);
  switch (op) {
    case "base64":
    case "base32":
    case "base58":
    case "base85":
    case "ascii_hex":
    case "binary":
    case "octal":
    case "decimal":
    case "url":
    case "html":
    case "unicode_escape":
    case "punycode":
    case "invisible_unicode":
    case "morse_code":
    case "caesar":
    case "vigenere":
    case "rail_fence":
    case "aes":
    case "rc4":
    case "compression":
    case "defang_url":
    case "basic_auth":
    case "string_escape":
      return {
        ...norm,
        kind: norm.kind === "decode" ? "encode" : "decode",
      };
    case "rot13": {
      const s = norm.shift ?? 13;
      const mod = ((s % 26) + 26) % 26;
      return { ...norm, shift: mod === 0 ? 13 : (26 - mod) % 26 || 13 };
    }
    case "rot47":
    case "atbash":
    case "xor":
    case "reverse":
      return norm;
    case "convert_charset":
      return {
        ...norm,
        fromCharset: norm.toCharset || "UTF-8",
        toCharset: norm.fromCharset || "UTF-8",
      };
    case "json_format":
    case "xml_pretty":
      return {
        ...norm,
        mode: (norm.mode || "pretty") === "minify" ? "pretty" : "minify",
      };
    case "case_transform":
      if ((norm.mode || "upper") === "upper") return { ...norm, mode: "lower" };
      if (norm.mode === "lower") return { ...norm, mode: "upper" };
      return norm;
    case "split_join":
      return {
        ...norm,
        splitDelim: norm.joinDelim ?? "\\n",
        joinDelim: norm.splitDelim ?? ",",
      };
    case "unix_timestamp": {
      const toUnix = norm.kind === "encode" || norm.mode === "to_unix" || norm.mode === "to_unix_ms";
      return {
        ...norm,
        kind: toUnix ? "decode" : "encode",
        mode: toUnix ? "to_iso" : norm.unit === "ms" ? "to_unix_ms" : "to_unix",
        unit: toUnix ? (norm.mode === "to_unix_ms" ? "ms" : "s") : undefined,
      };
    }
    case "number_base": {
      const { fromRadix, toRadix } = getNumberBasePair(norm);
      return {
        ...norm,
        fromRadix: toRadix,
        toRadix: fromRadix,
        mode: numberBaseToMode(toRadix, fromRadix),
        params: { ...(norm.params ?? {}), fromBase: String(toRadix), toBase: String(fromRadix) },
      };
    }
    default:
      return norm;
  }
}

function decodeBase64UrlSegment(seg: string): string | null {
  try {
    const padded = seg.replace(/-/g, "+").replace(/_/g, "/");
    const pad = padded.length % 4 === 0 ? "" : "=".repeat(4 - (padded.length % 4));
    const bin = atob(padded + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    return null;
  }
}

function prepareStepsForBackend(rawInput: string, steps: DecoderStep[]): DecoderStep[] {
  const prepared: DecoderStep[] = [];
  for (const rawStep of steps) {
    if (!rawStep.enabled) continue;
    const step = normalizeStepForUi(rawStep);
    const op = resolveCanonicalOp(step);

    if (op === "number_base") {
      const { fromRadix, toRadix } = getNumberBasePair(step);
      if (fromRadix === toRadix) continue;
      prepared.push({
        ...step,
        fromRadix,
        toRadix,
        mode: numberBaseToMode(fromRadix, toRadix),
      });
      continue;
    }

    if (op === "jwt_modify") {
      const patchRaw = (step.jwtPayload || "").trim();
      let resolvedPayload: string | undefined = patchRaw || undefined;
      if (patchRaw) {
        const parts = rawInput.trim().split(".");
        if (parts.length >= 2) {
          const decodedPay = decodeBase64UrlSegment(parts[1]);
          if (decodedPay) {
            try {
              const baseObj = JSON.parse(decodedPay);
              const patchObj = JSON.parse(patchRaw);
              if (
                baseObj &&
                typeof baseObj === "object" &&
                !Array.isArray(baseObj) &&
                patchObj &&
                typeof patchObj === "object" &&
                !Array.isArray(patchObj)
              ) {
                resolvedPayload = JSON.stringify({ ...baseObj, ...patchObj });
              }
            } catch {
              /* pass raw payload override to backend for explicit JSON error feedback */
            }
          }
        }
      }
      prepared.push({
        ...step,
        jwtPayload: resolvedPayload,
        jwtAlg: step.jwtAlg || "none",
        jwtSecret: step.jwtSecret || "",
      });
      continue;
    }

    prepared.push(step);
  }
  return prepared;
}

function formatPrettyContent(raw: string): { lines: string[]; isHttp: boolean; isJson: boolean } {
  if (!raw) return { lines: [], isHttp: false, isJson: false };
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      const pretty = JSON.stringify(JSON.parse(trimmed), null, 2);
      return { lines: pretty.split("\n"), isHttp: false, isJson: true };
    } catch {
      /* fallback to raw lines */
    }
  }
  const normalized = raw.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  const first = lines[0] ?? "";
  const isHttp =
    /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+\S+\s+HTTP\//i.test(first) ||
    /^HTTP\/\d/i.test(first);
  return { lines, isHttp, isJson: false };
}

function localizeEntropyAssessment(assessment: string | undefined, isKo: boolean): string {
  const val = assessment ?? "Too short to judge";
  if (!isKo) return val;
  switch (val) {
    case "Too short to judge":
      return "판단하기에 길이가 짧음";
    case "Low (structured text)":
      return "낮음 (구조화된 텍스트)";
    case "Medium":
      return "보통";
    case "High (likely compressed or encrypted)":
      return "높음 (압축 또는 암호화 가능성)";
    default:
      return val;
  }
}

interface DecoderEditorPaneProps {
  role: "input" | "output";
  label: string;
  value: string;
  editable?: boolean;
  onChange?: (next: string) => void;
  onClear: () => void;
  onSelectionChange?: (selected: string) => void;
  headerLeftExtra?: React.ReactNode;
  headerRightExtra?: React.ReactNode;
  hideTitleHeader?: boolean;
  selectionBadge?: string | null;
}

function DecoderEditorPane({
  role,
  label,
  value,
  editable = false,
  onChange,
  onClear,
  onSelectionChange,
  headerLeftExtra,
  headerRightExtra,
  hideTitleHeader = false,
  selectionBadge,
}: DecoderEditorPaneProps) {
  const { locale, t, formatNumber } = useI18n();
  const isKo = locale === "ko";
  const [viewMode, setViewMode] = React.useState<PaneViewMode>("raw");
  const [wrap, setWrap] = React.useState(true);
  const [showCrlf, setShowCrlf] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const viewTabRefs = React.useRef<Record<PaneViewMode, HTMLButtonElement | null>>({
    pretty: null,
    raw: null,
    hex: null,
  });

  const byteCount = React.useMemo(() => new TextEncoder().encode(value).length, [value]);
  const pretty = React.useMemo(() => formatPrettyContent(value), [value]);

  const rawLines = React.useMemo(() => {
    if (!value) return [] as Array<{ text: string; ending: "CRLF" | "LF" | "" }>;
    const out: Array<{ text: string; ending: "CRLF" | "LF" | "" }> = [];
    let start = 0;
    for (let i = 0; i < value.length; i++) {
      if (value[i] === "\r" && value[i + 1] === "\n") {
        out.push({ text: value.slice(start, i), ending: "CRLF" });
        i += 1;
        start = i + 1;
      } else if (value[i] === "\n") {
        out.push({ text: value.slice(start, i), ending: "LF" });
        start = i + 1;
      }
    }
    if (start <= value.length) {
      out.push({ text: value.slice(start), ending: "" });
    }
    return out;
  }, [value]);

  const handleCopy = () => {
    if (!value) return;
    void navigator.clipboard?.writeText(value);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1400);
  };

  const handleTextareaSelect = (el: HTMLTextAreaElement) => {
    if (!onSelectionChange) return;
    const start = el.selectionStart ?? 0;
    const end = el.selectionEnd ?? 0;
    onSelectionChange(end > start ? el.value.slice(start, end) : "");
  };

  const handleDomMouseUp = () => {
    if (!onSelectionChange) return;
    const sel = window.getSelection()?.toString() ?? "";
    onSelectionChange(sel);
  };

  const handleHexSelectBytes = React.useCallback(
    (bytes: Uint8Array | null) => {
      if (!onSelectionChange) return;
      if (!bytes || bytes.length === 0) {
        onSelectionChange("");
        return;
      }
      onSelectionChange(new TextDecoder("utf-8", { fatal: false }).decode(bytes));
    },
    [onSelectionChange],
  );

  const isHex = viewMode === "hex";
  const blankLineIdx = pretty.isHttp ? pretty.lines.indexOf("") : -1;
  const formattedBytes = t("common.bytes", { count: formatNumber(byteCount) });

  return (
    <div className="flex h-full min-h-0 flex-col bg-card">
      {!hideTitleHeader && (
        <div className="flex h-9 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-2.5">
          <div className="flex min-w-0 items-center gap-2">
            <span className="text-xs font-semibold tracking-tight text-foreground">{label}</span>
            {headerLeftExtra}
            <Badge variant="secondary" className="font-mono tabular-nums">
              {formattedBytes}
            </Badge>
            {selectionBadge && (
              <Badge
                variant="outline"
                className="border-border bg-secondary text-foreground font-mono tabular-nums"
              >
                {selectionBadge}
              </Badge>
            )}
          </div>
          <div className="flex items-center gap-1">
            <Button
              variant="ghost"
              size="xs"
              disabled={!value}
              onClick={handleCopy}
              title={t("common.copy")}
            >
              {copied ? (
                <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              {copied ? t("common.copied") : t("common.copy")}
            </Button>
            <Button
              variant="ghost"
              size="xs"
              disabled={!value}
              onClick={onClear}
              title={t("common.clear")}
            >
              <Trash2 className="h-3.5 w-3.5" /> {t("common.clear")}
            </Button>
            {headerRightExtra}
          </div>
        </div>
      )}

      {/* Pretty / Raw / Hex segmented switcher + Wrap / CRLF bar */}
      <span className="sr-only" role="status" aria-live="polite">
        {copied ? t("common.copied") : ""}
      </span>
      <div className="flex h-8 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-2.5">
        <div
          className="inline-flex items-center rounded-md border border-border/70 bg-secondary/80 p-0.5"
          role="tablist"
          aria-label={`${label}: ${t("editor.messageViews")}`}
        >
          {(
            [
              { id: "pretty", text: t("editor.pretty") },
              { id: "raw", text: t("editor.raw") },
              { id: "hex", text: t("editor.hex") },
            ] as const
          ).map((tab, idx, list) => {
            const active = viewMode === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  viewTabRefs.current[tab.id] = el;
                }}
                type="button"
                role="tab"
                aria-selected={active}
                tabIndex={active ? 0 : -1}
                onClick={() => setViewMode(tab.id)}
                onKeyDown={(e) => {
                  if (e.key === "ArrowRight") {
                    e.preventDefault();
                    const next = list[(idx + 1) % list.length].id;
                    setViewMode(next);
                    viewTabRefs.current[next]?.focus();
                  } else if (e.key === "ArrowLeft") {
                    e.preventDefault();
                    const next = list[(idx - 1 + list.length) % list.length].id;
                    setViewMode(next);
                    viewTabRefs.current[next]?.focus();
                  } else if (e.key === "Home") {
                    e.preventDefault();
                    const next = list[0].id;
                    setViewMode(next);
                    viewTabRefs.current[next]?.focus();
                  } else if (e.key === "End") {
                    e.preventDefault();
                    const next = list[list.length - 1].id;
                    setViewMode(next);
                    viewTabRefs.current[next]?.focus();
                  }
                }}
                className={cn(
                  "inline-flex h-5 items-center rounded-sm px-2 text-xs cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  active
                    ? "bg-background font-semibold text-foreground shadow-2xs ring-1 ring-border/70"
                    : "font-medium text-muted-foreground hover:text-foreground",
                )}
              >
                {tab.text}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-1">
          {hideTitleHeader && (
            <>
              <Badge variant="secondary" className="font-mono tabular-nums mr-1">
                {formatNumber(byteCount)} B
              </Badge>
              <Button
                variant="ghost"
                size="icon-xs"
                disabled={!value}
                onClick={handleCopy}
                aria-label={t("common.copy")}
                title={t("common.copy")}
              >
                {copied ? (
                  <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
              <Button
                variant="ghost"
                size="icon-xs"
                disabled={!value}
                onClick={onClear}
                aria-label={t("common.clear")}
                title={t("common.clear")}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            </>
          )}
          <Button
            variant={wrap && !isHex ? "secondary" : "ghost"}
            size="icon-xs"
            disabled={isHex}
            aria-pressed={wrap}
            aria-label={t("editor.wrapText")}
            title={t("editor.wrapText")}
            onClick={() => setWrap((w) => !w)}
          >
            <WrapText className="h-3.5 w-3.5" />
          </Button>
          <Button
            variant={showCrlf && !isHex ? "secondary" : "ghost"}
            size="icon-xs"
            disabled={isHex}
            aria-pressed={showCrlf}
            aria-label={t("editor.showCrlf")}
            title={t("editor.showCrlf")}
            onClick={() => setShowCrlf((s) => !s)}
          >
            <Pilcrow className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      {/* Body */}
      <div className="flex-1 min-h-0 overflow-hidden">
        {viewMode === "hex" ? (
          <HexEditor
            value={value}
            editable={editable}
            onChange={onChange}
            onSelectBytes={handleHexSelectBytes}
            title={label}
          />
        ) : viewMode === "raw" ? (
          editable && !showCrlf ? (
            <textarea
              value={value}
              onChange={(e) => onChange?.(e.target.value)}
              onSelect={(e) => handleTextareaSelect(e.currentTarget)}
              onKeyUp={(e) => handleTextareaSelect(e.currentTarget)}
              onMouseUp={(e) => handleTextareaSelect(e.currentTarget)}
              spellCheck={false}
              aria-label={label}
              placeholder={
                role === "input"
                  ? isKo
                    ? "텍스트, JWT, Base64, URL 인코딩 문자열, Hex 바이트 또는 로그를 붙여넣으세요..."
                    : "Paste or type text, JWT, Base64, URL-encoded payload, hex bytes, or logs..."
                  : ""
              }
              className={cn(
                "http-editor-text h-full w-full resize-none bg-card p-3 text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre overflow-x-auto",
              )}
            />
          ) : (
            <div onMouseUp={handleDomMouseUp} className="h-full overflow-auto bg-card py-2">
              {rawLines.length === 0 ? (
                <div className="px-3 py-1 text-xs text-muted-foreground">
                  {role === "input"
                    ? isKo
                      ? "입력 데이터가 비어 있습니다."
                      : "Empty input"
                    : isKo
                      ? "출력 결과가 아직 없습니다."
                      : "No output yet"}
                </div>
              ) : (
                rawLines.map((line, idx) => (
                  <div key={idx} className="flex hover:bg-accent/30">
                    <span className="http-editor-text w-10 shrink-0 select-none border-r border-border/60 pr-2 text-right text-muted-foreground tabular-nums">
                      {idx + 1}
                    </span>
                    <span
                      className={cn(
                        "http-editor-text flex-1 px-2 text-foreground",
                        wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                      )}
                    >
                      {line.text}
                      {showCrlf && line.ending && (
                        <span
                          aria-hidden="true"
                          className="ml-1 inline-flex select-none items-center rounded-xs border border-border bg-secondary px-1 font-mono text-xs text-muted-foreground"
                        >
                          {line.ending === "CRLF" ? "\\r\\n" : "\\n"}
                        </span>
                      )}
                    </span>
                  </div>
                ))
              )}
            </div>
          )
        ) : (
          <div onMouseUp={handleDomMouseUp} className="h-full overflow-auto bg-card py-2">
            {pretty.lines.length === 0 ? (
              <div className="px-3 py-1 text-xs text-muted-foreground">
                {role === "input"
                  ? isKo
                    ? "입력 데이터가 비어 있습니다."
                    : "Empty input"
                  : isKo
                    ? "출력 결과가 아직 없습니다."
                    : "No output yet"}
              </div>
            ) : (
              pretty.lines.map((line, idx) => {
                const inBody =
                  pretty.isJson || (pretty.isHttp && blankLineIdx >= 0 && idx > blankLineIdx);
                const html =
                  pretty.isHttp || pretty.isJson
                    ? highlightHttpLine(
                        line,
                        pretty.isHttp ? idx : idx + 1,
                        inBody,
                        pretty.isJson ? "json" : "auto",
                      )
                    : null;
                return (
                  <div key={idx} className="flex hover:bg-accent/30">
                    <span className="http-editor-text w-10 shrink-0 select-none border-r border-border/60 pr-2 text-right text-muted-foreground tabular-nums">
                      {idx + 1}
                    </span>
                    <span
                      className={cn(
                        "http-editor-text flex-1 px-2 text-foreground",
                        wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                      )}
                    >
                      {html !== null ? (
                        <span dangerouslySetInnerHTML={{ __html: html }} />
                      ) : (
                        line || "\u00A0"
                      )}
                      {showCrlf && idx < pretty.lines.length - 1 && (
                        <span
                          aria-hidden="true"
                          className="ml-1 inline-flex select-none items-center rounded-xs border border-border bg-secondary px-1 font-mono text-xs text-muted-foreground"
                        >
                          \n
                        </span>
                      )}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * Multi-step 3-pane Decoder Workbench:
 * Left: Collapsible categorized Operations Palette (8 categories, instant Ko/En search)
 * Middle: Live Recipe Pipeline (collapsible step cards, eye pass-through toggle, reorder, reverse, smart decode)
 * Right: Dual Input / Output editors (Pretty/Raw/Hex, 3-mode layout, selection decode, promote) + Right Rail (Library | Analysis)
 */
export function DecoderView({
  tabs,
  activeId,
  onSelectTab,
  onAddTab,
  onCloseTab,
  onUpdateTab,
  onOpenSettings,
}: DecoderViewProps) {
  const { locale, t, formatNumber } = useI18n();
  const isKo = locale === "ko";
  const L = React.useCallback((koText: string, enText: string) => (isKo ? koText : enText), [isKo]);

  const active = tabs.find((tab) => tab.id === activeId) ?? tabs[0];

  // Palette state
  const [paletteOpen, setPaletteOpen] = React.useState(true);
  const [paletteQuery, setPaletteQuery] = React.useState("");
  const [openCategories, setOpenCategories] = React.useState<Record<PaletteCategoryId, boolean>>({
    encoding: true,
    crypto: false,
    hashing: false,
    compression: false,
    web: false,
    extractors: false,
    text: false,
    forensics: false,
  });

  // Layout & selection state
  const [layoutMode, setLayoutMode] = React.useState<LayoutMode>("stack");
  const [combinedTab, setCombinedTab] = React.useState<"input" | "output">("input");
  const [decodingSelection, setDecodingSelection] = React.useState(false);
  const [inputSelection, setInputSelection] = React.useState("");

  // Live pipeline & analysis state
  const [output, setOutput] = React.useState("");
  const [analysisDto, setAnalysisDto] = React.useState<DecoderAnalysisDto | null>(null);
  const [pipelineError, setPipelineError] = React.useState<string | null>(null);
  const [liveStatus, setLiveStatus] = React.useState("");
  const [smartNote, setSmartNote] = React.useState<{
    tabId: string;
    note: string;
    suggestedSteps: DecoderStep[];
  } | null>(null);

  // Step collapse state
  const [collapsedSteps, setCollapsedSteps] = React.useState<Record<string, boolean>>({});

  // Save recipe inline form state
  const [savingRecipe, setSavingRecipe] = React.useState(false);
  const [recipeNameDraft, setRecipeNameDraft] = React.useState("");
  const [recipeSaveError, setRecipeSaveError] = React.useState<string | null>(null);
  const recipeNameInputRef = React.useRef<HTMLInputElement | null>(null);

  // Non-blocking inline Undo state
  const [clearedRecipeUndo, setClearedRecipeUndo] = React.useState<{
    tabId: string;
    steps: DecoderStep[];
  } | null>(null);
  const [deletedSavedRecipeUndo, setDeletedSavedRecipeUndo] = React.useState<{
    entry: RecipeLibraryEntry;
    index: number;
  } | null>(null);

  const combinedTabRefs = React.useRef<Record<"input" | "output", HTMLButtonElement | null>>({
    input: null,
    output: null,
  });

  // Library state
  const [savedRecipes, setSavedRecipes] = React.useState<RecipeLibraryEntry[]>(() =>
    loadSavedRecipes(),
  );
  const [libraryFilter, setLibraryFilter] = React.useState<"all" | "saved" | "template">("all");
  const [librarySearch, setLibrarySearch] = React.useState("");

  // Reset input selection when switching tabs
  React.useEffect(() => {
    setInputSelection("");
  }, [active?.id]);

  const effectiveInput = React.useMemo(() => {
    if (!active) return "";
    if (decodingSelection) {
      return inputSelection;
    }
    return active.input;
  }, [active, decodingSelection, inputSelection]);

  // Debounced live execution through backend.decoderPipeline
  React.useEffect(() => {
    if (!active) return;
    let alive = true;
    const timer = window.setTimeout(() => {
      const prepared = prepareStepsForBackend(effectiveInput, active.steps);
      if (prepared.length === 0) {
        if (alive) {
          setOutput(effectiveInput);
          setPipelineError(null);
        }
        return;
      }
      void backend
        .decoderPipeline(effectiveInput, prepared)
        .then((res) => {
          if (alive) {
            setOutput(res);
            setPipelineError(null);
          }
        })
        .catch((err) => {
          if (alive) {
            setPipelineError(err instanceof Error ? err.message : String(err));
          }
        });
    }, 80);
    return () => {
      alive = false;
      window.clearTimeout(timer);
    };
  }, [active?.id, effectiveInput, active?.steps]);

  // Debounced live analysis through backend.decoderAnalyze
  React.useEffect(() => {
    if (!active) return;
    let alive = true;
    const timer = window.setTimeout(() => {
      void backend
        .decoderAnalyze(effectiveInput)
        .then((res) => {
          if (alive) setAnalysisDto(res);
        })
        .catch((err) => {
          if (alive) {
            setPipelineError(err instanceof Error ? err.message : String(err));
          }
        });
    }, 100);
    return () => {
      alive = false;
      window.clearTimeout(timer);
    };
  }, [active?.id, effectiveInput]);

  const runSmartDecode = React.useCallback(async () => {
    if (!active) return;
    try {
      setPipelineError(null);
      const res = await backend.decoderSmartDecode(effectiveInput);
      const fmt = (res.format || "").trim();
      const lower = fmt.toLowerCase();
      if (fmt && lower !== "none") {
        setOutput(res.output);
        const opMap: Record<string, string> = {
          jwt: "jwt_decode",
          base64: "base64",
          base64url: "base64",
          base32: "base32",
          base58: "base58",
          base85: "base85",
          url: "url",
          html: "html",
          "ascii hex": "ascii_hex",
          hex: "ascii_hex",
          binary: "binary",
          octal: "octal",
          decimal: "decimal",
          morse: "morse_code",
          punycode: "punycode",
          gzip: "gzip",
          zlib: "zlib",
          deflate: "raw_deflate",
          brotli: "brotli",
          unicode: "string_escape",
        };
        const paletteId = opMap[lower] ?? "url";
        const spec = PALETTE_ITEMS.find((p) => p.id === paletteId);
        const step = spec ? spec.createStep() : PALETTE_ITEMS[0].createStep();
        if (lower === "base64url") step.alphabet = "base64url";
        const note = isKo ? `감지됨: ${fmt}` : `Detected: ${fmt}`;
        setSmartNote({
          tabId: active.id,
          note,
          suggestedSteps: [step],
        });
        setLiveStatus(note);
        return;
      }

      const analysis = analysisDto ?? (await backend.decoderAnalyze(effectiveInput));
      if (analysis.suggestedSteps.length > 0) {
        const prepared = prepareStepsForBackend(effectiveInput, analysis.suggestedSteps);
        const decoded = await backend.decoderPipeline(effectiveInput, prepared);
        setOutput(decoded);
        const labels = analysis.recognizedEncoding.join(" → ");
        const note = isKo ? `감지됨: ${labels}` : `Detected: ${labels}`;
        setSmartNote({
          tabId: active.id,
          note,
          suggestedSteps: analysis.suggestedSteps.map((s) => ({
            ...normalizeStepForUi(s),
            id: makeStepId(),
            enabled: true,
          })),
        });
        setLiveStatus(note);
        return;
      }

      setOutput(res.output);
      const noneNote = isKo ? "자동 감지된 인코딩이 없습니다." : "No encoding detected automatically.";
      setSmartNote({
        tabId: active.id,
        note: noneNote,
        suggestedSteps: [],
      });
      setLiveStatus(noneNote);
    } catch (err) {
      setPipelineError(err instanceof Error ? err.message : String(err));
    }
  }, [active, effectiveInput, analysisDto, isKo]);

  const runSmartDecodeRef = React.useRef(runSmartDecode);
  runSmartDecodeRef.current = runSmartDecode;

  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        (e.ctrlKey || e.metaKey) &&
        e.shiftKey &&
        !e.altKey &&
        (e.key.toLowerCase() === "d" || e.code === "KeyD")
      ) {
        e.preventDefault();
        void runSmartDecodeRef.current();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // Filtered palette items
  const filteredPalette = React.useMemo(() => {
    const q = paletteQuery.trim().toLowerCase();
    if (!q) return PALETTE_ITEMS;
    return PALETTE_ITEMS.filter((item) => {
      const cat = PALETTE_CATEGORIES.find((c) => c.id === item.category);
      return (
        item.labelEn.toLowerCase().includes(q) ||
        item.labelKo.toLowerCase().includes(q) ||
        item.descEn.toLowerCase().includes(q) ||
        item.descKo.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.canonicalOp.toLowerCase().includes(q) ||
        Boolean(cat && (cat.labelEn.toLowerCase().includes(q) || cat.labelKo.toLowerCase().includes(q))) ||
        item.keywords.some((k) => k.toLowerCase().includes(q))
      );
    });
  }, [paletteQuery]);

  const allCategoriesOpen = React.useMemo(
    () => PALETTE_CATEGORIES.every((c) => openCategories[c.id]),
    [openCategories],
  );

  const toggleAllCategories = () => {
    const nextVal = !allCategoriesOpen;
    const next = {} as Record<PaletteCategoryId, boolean>;
    for (const c of PALETTE_CATEGORIES) next[c.id] = nextVal;
    setOpenCategories(next);
  };

  const combinedLibrary = React.useMemo(() => {
    const all = [...savedRecipes, ...BUILTIN_TEMPLATES];
    const q = librarySearch.trim().toLowerCase();
    return all.filter((entry) => {
      if (libraryFilter !== "all" && entry.kind !== libraryFilter) return false;
      if (!q) return true;
      return (
        entry.name.toLowerCase().includes(q) ||
        (entry.nameKo?.toLowerCase().includes(q) ?? false) ||
        entry.description.toLowerCase().includes(q) ||
        (entry.descriptionKo?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [savedRecipes, libraryFilter, librarySearch]);

  const selectionByteLen = React.useMemo(
    () => new TextEncoder().encode(inputSelection).length,
    [inputSelection],
  );

  if (!active) return null;

  const activeSmart = smartNote && smartNote.tabId === active.id ? smartNote : null;
  const enabledStepCount = active.steps.filter((s) => s.enabled).length;

  const updateStep = (stepId: string, patch: Partial<DecoderStep>) => {
    onUpdateTab(active.id, {
      steps: active.steps.map((s) => (s.id === stepId ? { ...normalizeStepForUi(s), ...patch } : s)),
    });
  };

  const moveStep = (index: number, delta: -1 | 1) => {
    const target = index + delta;
    if (target < 0 || target >= active.steps.length) return;
    const copy = [...active.steps];
    const [moved] = copy.splice(index, 1);
    copy.splice(target, 0, moved);
    onUpdateTab(active.id, { steps: copy });
  };

  const addPaletteItem = (item: PaletteItemSpec) => {
    const nextStep = item.createStep();
    setClearedRecipeUndo(null);
    onUpdateTab(active.id, { steps: [...active.steps, nextStep] });
  };

  const clearRecipe = () => {
    if (active.steps.length === 0) return;
    setClearedRecipeUndo({
      tabId: active.id,
      steps: active.steps.map((s) => ({ ...s })),
    });
    onUpdateTab(active.id, { steps: [] });
    setLiveStatus(t("decoder.recipeUndoCleared"));
  };

  const undoClearRecipe = () => {
    if (!clearedRecipeUndo || clearedRecipeUndo.tabId !== active.id) return;
    onUpdateTab(active.id, { steps: clearedRecipeUndo.steps });
    setClearedRecipeUndo(null);
  };

  const reverseRecipe = () => {
    if (active.steps.length === 0) return;
    const reversed = [...active.steps].reverse().map(reverseStep);
    onUpdateTab(active.id, { steps: reversed });
  };

  const commitSaveRecipe = () => {
    const name = recipeNameDraft.trim();
    if (!name) {
      setRecipeSaveError(L("레시피 이름을 입력하세요.", "Enter a recipe name."));
      recipeNameInputRef.current?.focus();
      return;
    }
    if (active.steps.length === 0) return;
    setRecipeSaveError(null);
    const nextEntry: RecipeLibraryEntry = {
      id: `saved-${Date.now()}`,
      name,
      description: active.steps
        .map((s) => {
          const d = describeStepHeader(s, isKo);
          return `${d.title} (${d.summary})`;
        })
        .join(" → "),
      kind: "saved",
      steps: active.steps
        .map(({ id: _ignored, ...rest }) => normalizeStepForUi({ id: "", ...rest }))
        .map(({ id: _i, ...r }) => r),
    };
    const updated = [nextEntry, ...savedRecipes];
    setSavedRecipes(updated);
    persistSavedRecipes(updated);
    setRecipeNameDraft("");
    setSavingRecipe(false);
    setLiveStatus(L(`레시피 저장됨: ${name}`, `Saved recipe: ${name}`));
  };

  const useLibraryEntry = (entry: RecipeLibraryEntry) => {
    const nextSteps: DecoderStep[] = entry.steps.map((s) => ({
      ...s,
      id: makeStepId(),
    }));
    setClearedRecipeUndo(null);
    onUpdateTab(active.id, { steps: nextSteps });
  };

  const duplicateLibraryEntry = (entry: RecipeLibraryEntry) => {
    const baseName = isKo && entry.nameKo ? entry.nameKo : entry.name;
    const copy: RecipeLibraryEntry = {
      ...entry,
      id: `saved-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
      name: `${baseName} (${isKo ? "복사본" : "copy"})`,
      nameKo: undefined,
      kind: "saved",
      steps: entry.steps.map((s) => ({ ...s })),
    };
    const updated = [copy, ...savedRecipes];
    setSavedRecipes(updated);
    persistSavedRecipes(updated);
  };

  const deleteSavedRecipe = (id: string) => {
    const idx = savedRecipes.findIndex((r) => r.id === id);
    if (idx < 0) return;
    const entry = savedRecipes[idx];
    const updated = savedRecipes.filter((r) => r.id !== id);
    setSavedRecipes(updated);
    persistSavedRecipes(updated);
    setDeletedSavedRecipeUndo({ entry, index: idx });
    setLiveStatus(
      L(`레시피 삭제됨: ${entry.name}`, `Deleted recipe: ${entry.name}`),
    );
  };

  const undoDeleteSavedRecipe = () => {
    if (!deletedSavedRecipeUndo) return;
    const next = [...savedRecipes];
    const insertAt = Math.min(deletedSavedRecipeUndo.index, next.length);
    next.splice(insertAt, 0, deletedSavedRecipeUndo.entry);
    setSavedRecipes(next);
    persistSavedRecipes(next);
    setDeletedSavedRecipeUndo(null);
  };

  const applySuggestedSteps = () => {
    if (!analysisDto || analysisDto.suggestedSteps.length === 0) return;
    const nextSteps: DecoderStep[] = analysisDto.suggestedSteps.map((s) => ({
      ...normalizeStepForUi(s),
      id: makeStepId(),
      enabled: true,
    }));
    onUpdateTab(active.id, { steps: nextSteps });
  };

  const layoutToggle = (
    <div
      className="inline-flex items-center rounded-md border border-border/70 bg-secondary/80 p-0.5 ml-1"
      role="group"
      aria-label={L("편집기 레이아웃", "Decoder layout mode")}
    >
      <button
        type="button"
        onClick={() => setLayoutMode("side")}
        aria-pressed={layoutMode === "side"}
        aria-label={L("좌우 분할", "Side by side layout")}
        title={L("좌우 분할", "Side by side")}
        className={cn(
          "inline-flex h-6 w-6 items-center justify-center rounded-sm cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          layoutMode === "side"
            ? "bg-background text-foreground shadow-2xs ring-1 ring-border/70"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Columns2 className="h-3.5 w-3.5" />
      </button>
      <button
        type="button"
        onClick={() => setLayoutMode("stack")}
        aria-pressed={layoutMode === "stack"}
        aria-label={L("상하 분할", "Stacked layout")}
        title={L("상하 분할", "Stacked")}
        className={cn(
          "inline-flex h-6 w-6 items-center justify-center rounded-sm cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          layoutMode === "stack"
            ? "bg-background text-foreground shadow-2xs ring-1 ring-border/70"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Rows2 className="h-3.5 w-3.5" />
      </button>
      <button
        type="button"
        onClick={() => setLayoutMode("tabs")}
        aria-pressed={layoutMode === "tabs"}
        aria-label={L("단일 탭 보기", "Tabbed layout")}
        title={L("단일 탭 보기", "Tabbed")}
        className={cn(
          "inline-flex h-6 w-6 items-center justify-center rounded-sm cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          layoutMode === "tabs"
            ? "bg-background text-foreground shadow-2xs ring-1 ring-border/70"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Square className="h-3.5 w-3.5" />
      </button>
    </div>
  );

  const promoteOutputButton = (
    <Button
      variant="outline"
      size="xs"
      disabled={!output}
      onClick={() => onUpdateTab(active.id, { input: output })}
      title={t("decoder.useAsInput")}
      aria-label={t("decoder.useAsInput")}
    >
      <ArrowUp className="h-3.5 w-3.5" /> {t("decoder.useAsInput")}
    </Button>
  );

  const selectionBadge = decodingSelection
    ? isKo
      ? `선택: ${formatNumber(selectionByteLen)} B`
      : `Selection: ${formatNumber(selectionByteLen)} B`
    : null;

  const renderDirectionSelect = (
    step: DecoderStep,
    ariaLabel: string,
    decodeLabel = L("디코드", "Decode"),
    encodeLabel = L("인코드", "Encode"),
  ) => (
    <div className="flex flex-col gap-1">
      <span className="text-xs text-muted-foreground">{L("방향", "Direction")}</span>
      <Select
        value={step.kind === "encode" ? "encode" : "decode"}
        onValueChange={(v) => updateStep(step.id, { kind: v as "decode" | "encode" })}
      >
        <SelectTrigger aria-label={ariaLabel}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="decode">{decodeLabel}</SelectItem>
          <SelectItem value="encode">{encodeLabel}</SelectItem>
        </SelectContent>
      </Select>
    </div>
  );

  const renderStepControls = (rawStep: DecoderStep) => {
    const step = normalizeStepForUi(rawStep);
    const op = resolveCanonicalOp(step);

    switch (op) {
      case "base64": {
        const isUrl = (step.alphabet || "standard").toLowerCase().includes("url");
        return (
          <div className="flex flex-col gap-2">
            <div className="grid grid-cols-2 gap-2">
              {renderDirectionSelect(step, L("Base64 방향", "Base64 direction"))}
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("알파벳", "Alphabet")}</span>
                <Select
                  value={isUrl ? "base64url" : "standard"}
                  onValueChange={(v) =>
                    updateStep(step.id, {
                      alphabet: v,
                      padding: v === "base64url" ? false : true,
                    })
                  }
                >
                  <SelectTrigger aria-label={L("Base64 알파벳", "Base64 alphabet")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="standard">{L("표준 (RFC 4648)", "Standard")}</SelectItem>
                    <SelectItem value="base64url">Base64URL</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            {step.kind === "encode" && (
              <label className="flex items-center justify-between gap-2 text-xs text-foreground cursor-pointer select-none">
                <span>{L("패딩 (=) 포함", "Include padding (=)")}</span>
                <Switch
                  checked={step.padding ?? !isUrl}
                  onCheckedChange={(checked) => updateStep(step.id, { padding: checked })}
                />
              </label>
            )}
          </div>
        );
      }

      case "base32":
        return (
          <div className="flex flex-col gap-2">
            {renderDirectionSelect(step, L("Base32 방향", "Base32 direction"))}
            {step.kind === "encode" && (
              <label className="flex items-center justify-between gap-2 text-xs text-foreground cursor-pointer select-none">
                <span>{L("패딩 (=) 포함", "Include padding (=)")}</span>
                <Switch
                  checked={step.padding ?? true}
                  onCheckedChange={(checked) => updateStep(step.id, { padding: checked })}
                />
              </label>
            )}
          </div>
        );

      case "base58":
        return renderDirectionSelect(step, L("Base58 방향", "Base58 direction"));

      case "base85":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("Base85 방향", "Base85 direction"))}
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("알파벳", "Alphabet")}</span>
              <Select
                value={(step.alphabet || "ascii85").toLowerCase().includes("1924") ? "rfc1924" : "ascii85"}
                onValueChange={(v) => updateStep(step.id, { alphabet: v })}
              >
                <SelectTrigger aria-label={L("Base85 알파벳", "Base85 alphabet")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="ascii85">ASCII85 (Adobe)</SelectItem>
                  <SelectItem value="rfc1924">RFC 1924</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        );

      case "ascii_hex":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("ASCII Hex 방향", "ASCII hex direction"))}
            {step.kind === "encode" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("구분자", "Delimiter")}</span>
                <Select
                  value={step.delimiter || "none"}
                  onValueChange={(v) => updateStep(step.id, { delimiter: v, mode: v })}
                >
                  <SelectTrigger aria-label={L("ASCII Hex 구분자", "ASCII hex delimiter")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="none">{L("없음 (4865)", "None (4865)")}</SelectItem>
                    <SelectItem value="space">{L("공백 (48 65)", "Space (48 65)")}</SelectItem>
                    <SelectItem value="colon">{L("콜론 (48:65)", "Colon (48:65)")}</SelectItem>
                    <SelectItem value="comma">{L("쉼표 (48,65)", "Comma (48,65)")}</SelectItem>
                    <SelectItem value="slash_x">{"\\xNN"}</SelectItem>
                    <SelectItem value="0x">0xNN</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
        );

      case "binary":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("2진수 방향", "Binary direction"))}
            {step.kind === "encode" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("구분자", "Delimiter")}</span>
                <Select
                  value={step.delimiter || "space"}
                  onValueChange={(v) => updateStep(step.id, { delimiter: v })}
                >
                  <SelectTrigger aria-label={L("2진수 구분자", "Binary delimiter")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="space">{L("공백", "Space")}</SelectItem>
                    <SelectItem value="none">{L("없음", "None")}</SelectItem>
                    <SelectItem value="colon">{L("콜론 (:)", "Colon (:)")}</SelectItem>
                    <SelectItem value="comma">{L("쉼표 (,)", "Comma (,)")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
        );

      case "octal":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("8진수 방향", "Octal direction"))}
            {step.kind === "encode" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("구분자", "Delimiter")}</span>
                <Select
                  value={step.delimiter || "space"}
                  onValueChange={(v) => updateStep(step.id, { delimiter: v })}
                >
                  <SelectTrigger aria-label={L("8진수 구분자", "Octal delimiter")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="space">{L("공백 (110 151)", "Space")}</SelectItem>
                    <SelectItem value="slash">{"\\110\\151"}</SelectItem>
                    <SelectItem value="none">{L("없음", "None")}</SelectItem>
                    <SelectItem value="colon">{L("콜론 (:)", "Colon (:)")}</SelectItem>
                    <SelectItem value="comma">{L("쉼표 (,)", "Comma (,)")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
        );

      case "decimal":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("10진수 방향", "Decimal direction"))}
            {step.kind === "encode" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("구분자", "Delimiter")}</span>
                <Select
                  value={step.delimiter || "space"}
                  onValueChange={(v) => updateStep(step.id, { delimiter: v })}
                >
                  <SelectTrigger aria-label={L("10진수 구분자", "Decimal delimiter")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="space">{L("공백", "Space")}</SelectItem>
                    <SelectItem value="comma">{L("쉼표 (,)", "Comma (,)")}</SelectItem>
                    <SelectItem value="colon">{L("콜론 (:)", "Colon (:)")}</SelectItem>
                    <SelectItem value="newline">{L("줄 바꿈", "Newline")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
        );

      case "url":
        return (
          <div className="flex flex-col gap-2">
            <div className="grid grid-cols-2 gap-2">
              {renderDirectionSelect(step, L("URL 방향", "URL direction"))}
              {step.kind === "encode" && (
                <div className="flex flex-col gap-1">
                  <span className="text-xs text-muted-foreground">{L("모드", "Mode")}</span>
                  <Select
                    value={step.mode || "key"}
                    onValueChange={(v) => updateStep(step.id, { mode: v })}
                  >
                    <SelectTrigger aria-label={L("URL 인코딩 모드", "URL encode mode")}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="key">{L("주요 문자", "Key characters")}</SelectItem>
                      <SelectItem value="all">{L("전체 바이트", "All bytes")}</SelectItem>
                      <SelectItem value="unicode">Unicode %uXXXX</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              )}
            </div>
            <label className="flex items-center justify-between gap-2 text-xs text-foreground cursor-pointer select-none">
              <span>{L("+ 기호를 공백으로 처리", "Plus as space")}</span>
              <Switch
                checked={step.plusAsSpace ?? step.kind === "decode"}
                onCheckedChange={(checked) => updateStep(step.id, { plusAsSpace: checked })}
              />
            </label>
          </div>
        );

      case "html":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("HTML 방향", "HTML direction"))}
            {step.kind === "encode" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("모드", "Mode")}</span>
                <Select
                  value={step.mode || "key"}
                  onValueChange={(v) => updateStep(step.id, { mode: v })}
                >
                  <SelectTrigger aria-label={L("HTML 인코딩 모드", "HTML encode mode")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="key">{L("주요 문자", "Key characters")}</SelectItem>
                    <SelectItem value="all">{L("전체 문자", "All characters")}</SelectItem>
                    <SelectItem value="numeric">{L("10진 엔티티", "Numeric entities")}</SelectItem>
                    <SelectItem value="hex">{L("16진 엔티티", "Hex entities")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
        );

      case "unicode_escape":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("유니코드 이스케이프 방향", "Unicode escape direction"))}
            {step.kind === "encode" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("형식", "Format")}</span>
                <Select
                  value={step.mode || "utf16"}
                  onValueChange={(v) => updateStep(step.id, { mode: v })}
                >
                  <SelectTrigger aria-label={L("유니코드 이스케이프 형식", "Unicode escape format")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="utf16">{"\\uXXXX (All)"}</SelectItem>
                    <SelectItem value="non_ascii">{L("\\uXXXX (비ASCII만)", "\\uXXXX (Non-ASCII)")}</SelectItem>
                    <SelectItem value="braces">{"\\u{X} (ES6)"}</SelectItem>
                    <SelectItem value="percent">%uXXXX</SelectItem>
                    <SelectItem value="hex">{"\\xNN (UTF-8)"}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
        );

      case "punycode":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("Punycode 방향", "Punycode direction"))}
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("모드", "Mode")}</span>
              <Select
                value={step.mode || "idna"}
                onValueChange={(v) => updateStep(step.id, { mode: v })}
              >
                <SelectTrigger aria-label={L("Punycode 모드", "Punycode mode")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="idna">{L("도메인 (xn--)", "IDNA Domain (xn--)")}</SelectItem>
                  <SelectItem value="raw">{L("Raw 레이블", "Raw Punycode")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        );

      case "invisible_unicode":
        return (
          <div className="flex flex-col gap-2">
            {renderDirectionSelect(step, L("보이지 않는 유니코드 방향", "Invisible Unicode direction"))}
            {step.kind === "encode" && (
              <label className="flex items-center justify-between gap-2 text-xs text-foreground cursor-pointer select-none">
                <span>{L("U+E0001 / U+E007F 태그 감싸기", "Wrap with U+E0001 / U+E007F")}</span>
                <Switch
                  checked={Boolean(step.wrapTags)}
                  onCheckedChange={(checked) => updateStep(step.id, { wrapTags: checked })}
                />
              </label>
            )}
          </div>
        );

      case "morse_code":
        return renderDirectionSelect(step, L("모스 부호 방향", "Morse code direction"));

      case "xor":
        return (
          <div className="flex flex-col gap-2">
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("XOR 키", "XOR key")}</span>
              <Input
                value={step.key ?? ""}
                onChange={(e) => updateStep(step.id, { key: e.target.value })}
                placeholder={L("문자열 또는 16진수 키 (예: 42 또는 secret)", "Key string or hex bytes (e.g. 42 or secret)")}
                className="font-mono"
                aria-label={L("XOR 키", "XOR key")}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("키 인코딩", "Key encoding")}</span>
                <Select
                  value={(step.keyEncoding || "utf8").toLowerCase()}
                  onValueChange={(v) => updateStep(step.id, { keyEncoding: v })}
                >
                  <SelectTrigger aria-label={L("XOR 키 인코딩", "XOR key encoding")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="utf8">UTF-8</SelectItem>
                    <SelectItem value="hex">Hex</SelectItem>
                    <SelectItem value="decimal">Decimal</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("출력 형식", "Output")}</span>
                <Select
                  value={(step.outputEncoding || "raw").toLowerCase()}
                  onValueChange={(v) => updateStep(step.id, { outputEncoding: v })}
                >
                  <SelectTrigger aria-label={L("XOR 출력 형식", "XOR output encoding")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="raw">{L("원본 (UTF-8)", "Raw / UTF-8")}</SelectItem>
                    <SelectItem value="hex">Hex</SelectItem>
                    <SelectItem value="base64">Base64</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          </div>
        );

      case "xor_brute":
        return (
          <div className="grid grid-cols-2 gap-2">
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("입력 인코딩", "Input format")}</span>
              <Select
                value={(step.encoding || "hex").toLowerCase()}
                onValueChange={(v) => updateStep(step.id, { encoding: v })}
              >
                <SelectTrigger aria-label={L("XOR 브루트포스 입력 형식", "XOR brute input encoding")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="hex">Hex</SelectItem>
                  <SelectItem value="base64">Base64</SelectItem>
                  <SelectItem value="raw">{L("원본 바이트", "Raw bytes")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("예상 평문 (Crib)", "Known crib")}</span>
              <Input
                value={step.crib ?? ""}
                onChange={(e) => updateStep(step.id, { crib: e.target.value })}
                placeholder={L("선택 (예: flag{)", "Optional (e.g. flag{)")}
                className="font-mono"
                aria-label={L("XOR 브루트포스 예상 평문", "XOR brute crib")}
              />
            </div>
          </div>
        );

      case "rot13":
        return (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{L("회전 수 (Shift)", "Shift amount")}</span>
            <Input
              type="number"
              value={step.shift ?? 13}
              onChange={(e) => {
                const n = Number.parseInt(e.target.value, 10);
                updateStep(step.id, { shift: Number.isNaN(n) ? 13 : n });
              }}
              className="font-mono tabular-nums"
              aria-label={L("ROT13 회전 수", "ROT13 shift")}
            />
          </div>
        );

      case "rot47":
        return (
          <p className="text-xs text-muted-foreground">
            {L(
              "ASCII 33('!')..126('~') 문자를 47자리 회전합니다. 두 번 적용하면 원문으로 복원됩니다.",
              "Rotates printable ASCII 33..126 by 47 positions. Applying twice restores the original input.",
            )}
          </p>
        );

      case "caesar":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("시저 암호 방향", "Caesar direction"))}
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("이동량 (Shift)", "Shift")}</span>
              <Input
                type="number"
                value={step.shift ?? 3}
                onChange={(e) => {
                  const n = Number.parseInt(e.target.value, 10);
                  updateStep(step.id, { shift: Number.isNaN(n) ? 0 : n });
                }}
                className="font-mono tabular-nums"
                aria-label={L("시저 이동량", "Caesar shift")}
              />
            </div>
          </div>
        );

      case "atbash":
        return (
          <p className="text-xs text-muted-foreground">
            {L(
              "영문 알파벳을 역순(A ↔ Z)으로 치환하는 대칭 암호입니다.",
              "Mirrors Latin letters A..Z to Z..A. Self-inverse operation.",
            )}
          </p>
        );

      case "vigenere":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("비즈네르 방향", "Vigenere direction"))}
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("키워드", "Key")}</span>
              <Input
                value={step.key ?? ""}
                onChange={(e) => updateStep(step.id, { key: e.target.value })}
                placeholder="KEY"
                className="font-mono"
                aria-label={L("비즈네르 키", "Vigenere key")}
              />
            </div>
          </div>
        );

      case "rail_fence":
        return (
          <div className="@container">
            <div className="grid grid-cols-1 gap-1.5 @[280px]:grid-cols-2 @[360px]:grid-cols-3">
              {renderDirectionSelect(step, L("레일 펜스 방향", "Rail fence direction"))}
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("레일 수", "Rails")}</span>
                <Input
                  type="number"
                  min={2}
                  value={step.rails ?? 3}
                  onChange={(e) => {
                    const n = Number.parseInt(e.target.value, 10);
                    updateStep(step.id, { rails: Number.isNaN(n) ? 2 : Math.max(2, n) });
                  }}
                  className="font-mono tabular-nums"
                  aria-label={L("레일 수", "Rail fence rails")}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("오프셋", "Offset")}</span>
                <Input
                  type="number"
                  min={0}
                  value={step.offset ?? 0}
                  onChange={(e) => {
                    const n = Number.parseInt(e.target.value, 10);
                    updateStep(step.id, { offset: Number.isNaN(n) ? 0 : Math.max(0, n) });
                  }}
                  className="font-mono tabular-nums"
                  aria-label={L("레일 펜스 오프셋", "Rail fence offset")}
                />
              </div>
            </div>
          </div>
        );

      case "aes":
        return (
          <div className="@container flex flex-col gap-2">
            <div className="grid grid-cols-1 gap-1.5 @[280px]:grid-cols-2 @[360px]:grid-cols-3">
              {renderDirectionSelect(
                step,
                L("AES 방향", "AES direction"),
                L("복호화", "Decrypt"),
                L("암호화", "Encrypt"),
              )}
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("모드", "Mode")}</span>
                <Select
                  value={(step.mode || "cbc").toLowerCase()}
                  onValueChange={(v) => updateStep(step.id, { mode: v })}
                >
                  <SelectTrigger aria-label={L("AES 모드", "AES mode")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="cbc">CBC</SelectItem>
                    <SelectItem value="ctr">CTR</SelectItem>
                    <SelectItem value="ecb">ECB</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("암호문 형식", "Encoding")}</span>
                <Select
                  value={(step.encoding || step.alphabet || "base64").toLowerCase()}
                  onValueChange={(v) => updateStep(step.id, { encoding: v, alphabet: v })}
                >
                  <SelectTrigger aria-label={L("AES 암호문 형식", "AES ciphertext encoding")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="base64">Base64</SelectItem>
                    <SelectItem value="hex">Hex</SelectItem>
                    <SelectItem value="raw">Raw</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("키 (Hex 또는 UTF-8)", "Key (Hex or UTF-8)")}</span>
              <Input
                value={step.key ?? ""}
                onChange={(e) => updateStep(step.id, { key: e.target.value })}
                placeholder={L("16 / 24 / 32 바이트 또는 hex:...", "16, 24, or 32 bytes (or hex:...)")}
                className="font-mono"
                aria-label={L("AES 키", "AES key")}
              />
            </div>
            {(step.mode || "cbc").toLowerCase() !== "ecb" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("IV (16바이트 Hex)", "IV (Hex)")}</span>
                <Input
                  value={step.iv ?? ""}
                  onChange={(e) => updateStep(step.id, { iv: e.target.value })}
                  placeholder={L("32자리 Hex (16바이트)", "32 hex chars (16 bytes)")}
                  className="font-mono"
                  aria-label={L("AES IV", "AES IV")}
                />
              </div>
            )}
          </div>
        );

      case "rc4":
        return (
          <div className="@container flex flex-col gap-2">
            <div className="grid grid-cols-1 gap-1.5 @[280px]:grid-cols-2 @[360px]:grid-cols-3">
              {renderDirectionSelect(
                step,
                L("RC4 방향", "RC4 direction"),
                L("복호화", "Decrypt"),
                L("암호화", "Encrypt"),
              )}
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("키 인코딩", "Key enc")}</span>
                <Select
                  value={(step.keyEncoding || "utf8").toLowerCase()}
                  onValueChange={(v) => updateStep(step.id, { keyEncoding: v })}
                >
                  <SelectTrigger aria-label={L("RC4 키 인코딩", "RC4 key encoding")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="utf8">UTF-8</SelectItem>
                    <SelectItem value="hex">Hex</SelectItem>
                    <SelectItem value="decimal">Decimal</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("암호문 형식", "Ciphertext")}</span>
                <Select
                  value={(step.outputEncoding || "hex").toLowerCase()}
                  onValueChange={(v) => updateStep(step.id, { outputEncoding: v })}
                >
                  <SelectTrigger aria-label={L("RC4 암호문 형식", "RC4 ciphertext encoding")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="hex">Hex</SelectItem>
                    <SelectItem value="base64">Base64</SelectItem>
                    <SelectItem value="raw">Raw</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("RC4 키", "RC4 key")}</span>
              <Input
                value={step.key ?? ""}
                onChange={(e) => updateStep(step.id, { key: e.target.value })}
                placeholder={L("비밀 키 입력...", "Enter RC4 key...")}
                className="font-mono"
                aria-label={L("RC4 키", "RC4 key")}
              />
            </div>
          </div>
        );

      case "hash":
        return (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{L("해시 알고리즘", "Algorithm")}</span>
            <Select
              value={step.algorithm || "SHA-256"}
              onValueChange={(v) => updateStep(step.id, { kind: "hash", algorithm: v })}
            >
              <SelectTrigger aria-label={L("해시 알고리즘", "Hash algorithm")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {HASH_ALGORITHMS.map((alg) => (
                  <SelectItem key={alg} value={alg}>
                    {alg}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        );

      case "hmac":
        return (
          <div className="flex flex-col gap-2">
            <div className="grid grid-cols-2 gap-2">
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("알고리즘", "Algorithm")}</span>
                <Select
                  value={step.algorithm || "SHA-256"}
                  onValueChange={(v) => updateStep(step.id, { algorithm: v })}
                >
                  <SelectTrigger aria-label={L("HMAC 알고리즘", "HMAC algorithm")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {HMAC_ALGORITHMS.map((alg) => (
                      <SelectItem key={alg} value={alg}>
                        {alg}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("출력 형식", "Output")}</span>
                <Select
                  value={step.mode || "hex"}
                  onValueChange={(v) => updateStep(step.id, { mode: v })}
                >
                  <SelectTrigger aria-label={L("HMAC 출력 형식", "HMAC output encoding")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="hex">Hex</SelectItem>
                    <SelectItem value="base64">Base64</SelectItem>
                    <SelectItem value="base64url">Base64URL</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("비밀 키", "Secret key")}</span>
              <Input
                value={step.key ?? ""}
                onChange={(e) => updateStep(step.id, { key: e.target.value })}
                placeholder={L("공유 비밀키 또는 hex:...", "Shared secret or hex:...")}
                className="font-mono"
                aria-label={L("HMAC 비밀 키", "HMAC secret key")}
              />
            </div>
          </div>
        );

      case "crc32":
        return (
          <p className="text-xs text-muted-foreground">
            {L(
              "IEEE 802.3 표준 32비트 CRC 체크섬을 8자리 16진수로 계산합니다.",
              "Computes IEEE 802.3 32-bit CRC checksum as lowercase hex.",
            )}
          </p>
        );

      case "adler32":
        return (
          <p className="text-xs text-muted-foreground">
            {L(
              "Zlib 호환 32비트 Adler-32 체크섬을 계산합니다.",
              "Computes Zlib-compatible 32-bit Adler-32 checksum.",
            )}
          </p>
        );

      case "fnv1a":
        return (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{L("비트 폭", "Bit width")}</span>
            <Select
              value={String(step.bits ?? "32")}
              onValueChange={(v) => updateStep(step.id, { bits: v })}
            >
              <SelectTrigger aria-label={L("FNV-1a 비트 폭", "FNV-1a bit width")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="32">32-bit</SelectItem>
                <SelectItem value="64">64-bit</SelectItem>
              </SelectContent>
            </Select>
          </div>
        );

      case "pbkdf2":
        return (
          <div className="flex flex-col gap-2">
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("솔트 (UTF-8 또는 hex:)", "Salt (UTF-8 or hex:)")}</span>
              <Input
                value={step.salt ?? ""}
                onChange={(e) => updateStep(step.id, { salt: e.target.value })}
                placeholder="salt"
                className="font-mono"
                aria-label={L("PBKDF2 솔트", "PBKDF2 salt")}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("반복 횟수", "Iterations")}</span>
                <Input
                  type="number"
                  min={1}
                  value={step.iterations ?? 10000}
                  onChange={(e) => {
                    const n = Number.parseInt(e.target.value, 10);
                    updateStep(step.id, { iterations: Number.isNaN(n) ? 1000 : Math.max(1, n) });
                  }}
                  className="font-mono tabular-nums"
                  aria-label={L("PBKDF2 반복 횟수", "PBKDF2 iterations")}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("키 길이 (바이트)", "Key length (B)")}</span>
                <Input
                  type="number"
                  min={1}
                  max={256}
                  value={step.keyLen ?? 32}
                  onChange={(e) => {
                    const n = Number.parseInt(e.target.value, 10);
                    updateStep(step.id, { keyLen: Number.isNaN(n) ? 32 : Math.max(1, Math.min(256, n)) });
                  }}
                  className="font-mono tabular-nums"
                  aria-label={L("PBKDF2 키 길이", "PBKDF2 key length")}
                />
              </div>
            </div>
          </div>
        );

      case "compression":
        return (
          <div className="flex flex-col gap-2">
            <div className="grid grid-cols-2 gap-2">
              {renderDirectionSelect(
                step,
                L("압축 방향", "Compression direction"),
                L("압축 해제", "Decompress"),
                L("압축", "Compress"),
              )}
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("포맷", "Format")}</span>
                <Select
                  value={(step.algorithm || "gzip").toLowerCase()}
                  onValueChange={(v) => updateStep(step.id, { algorithm: v })}
                >
                  <SelectTrigger aria-label={L("압축 포맷", "Compression format")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="gzip">Gzip</SelectItem>
                    <SelectItem value="zlib">Zlib</SelectItem>
                    <SelectItem value="raw_deflate">Raw DEFLATE</SelectItem>
                    <SelectItem value="brotli">Brotli</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            {step.kind === "encode" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("압축 출력 인코딩", "Output encoding")}</span>
                <Select
                  value={(step.outputEncoding || "raw").toLowerCase()}
                  onValueChange={(v) => updateStep(step.id, { outputEncoding: v })}
                >
                  <SelectTrigger aria-label={L("압축 출력 인코딩", "Compression output encoding")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="raw">{L("원본 바이너리", "Raw binary")}</SelectItem>
                    <SelectItem value="base64">Base64</SelectItem>
                    <SelectItem value="hex">Hex</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
        );

      case "jwt_decode":
        return (
          <p className="text-xs text-muted-foreground">
            {L(
              "JWT 헤더와 페이로드 Base64URL 세그먼트를 JSON으로 디코딩하고 서명을 함께 표시합니다.",
              "Decodes JWT header and payload segments into formatted JSON alongside the signature.",
            )}
          </p>
        );

      case "jwt_modify": {
        const alg = step.jwtAlg || "none";
        return (
          <div className="flex flex-col gap-2">
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("알고리즘 / 모드", "Mode / Algorithm")}</span>
              <Select
                value={alg}
                onValueChange={(v) => updateStep(step.id, { jwtAlg: v })}
              >
                <SelectTrigger aria-label={L("JWT 알고리즘", "JWT algorithm")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">{L("alg: none (서명 제거)", "alg: none (strip signature)")}</SelectItem>
                  <SelectItem value="HS256">{L("HS256 (비밀키 서명)", "HS256 (sign with secret)")}</SelectItem>
                  <SelectItem value="HS384">{L("HS384 (비밀키 서명)", "HS384 (sign with secret)")}</SelectItem>
                  <SelectItem value="HS512">{L("HS512 (비밀키 서명)", "HS512 (sign with secret)")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            {alg.toLowerCase() !== "none" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("HMAC 비밀키", "HMAC secret")}</span>
                <Input
                  value={step.jwtSecret ?? ""}
                  onChange={(e) => updateStep(step.id, { jwtSecret: e.target.value })}
                  placeholder={L("서명 비밀키...", "Signing secret...")}
                  className="font-mono"
                  aria-label={L("JWT 서명 비밀키", "JWT signing secret")}
                />
              </div>
            )}
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">
                {L("페이로드 JSON 패치 (선택)", "Payload JSON patch (optional)")}
              </span>
              <textarea
                value={step.jwtPayload ?? ""}
                onChange={(e) => updateStep(step.id, { jwtPayload: e.target.value })}
                spellCheck={false}
                placeholder='{"role":"admin"}'
                aria-label={L("JWT 페이로드 JSON 패치", "JWT payload JSON patch")}
                className="h-16 w-full resize-y rounded-sm border border-input bg-background px-2 py-1.5 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </div>
          </div>
        );
      }

      case "parse_url":
        return (
          <p className="text-xs text-muted-foreground">
            {L(
              "URL의 스킴, 호스트, 포트, 경로, 쿼리 파라미터, 프래그먼트를 JSON으로 분해합니다.",
              "Parses scheme, host, port, path, query parameters, and fragment into JSON.",
            )}
          </p>
        );

      case "parse_cookie":
        return (
          <p className="text-xs text-muted-foreground">
            {L(
              "Cookie 또는 Set-Cookie 헤더의 키-값과 보안 속성(HttpOnly, Secure, SameSite)을 JSON으로 분석합니다.",
              "Parses Cookie and Set-Cookie headers with attributes into structured JSON.",
            )}
          </p>
        );

      case "defang_url":
        return renderDirectionSelect(
          step,
          L("URL 무해화 방향", "Defang direction"),
          L("복원 (Refang)", "Refang (restore)"),
          L("무해화 (Defang)", "Defang (neutralize)"),
        );

      case "ip_convert":
        return (
          <p className="text-xs text-muted-foreground">
            {L(
              "IPv4 또는 CIDR(예: 192.168.1.10/24)을 32비트 정수, Hex, 2진수, 네트워크/브로드캐스트 주소로 변환합니다.",
              "Converts IPv4/CIDR (e.g. 192.168.1.10/24) to int32, hex, binary, mask, and subnet bounds.",
            )}
          </p>
        );

      case "basic_auth":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("HTTP Basic Auth 방향", "HTTP Basic Auth direction"))}
            {step.kind === "encode" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("출력 형식", "Format")}</span>
                <Select
                  value={step.mode || "header"}
                  onValueChange={(v) => updateStep(step.id, { mode: v })}
                >
                  <SelectTrigger aria-label={L("Basic Auth 인코딩 형식", "Basic auth encode mode")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="header">Authorization: Basic ...</SelectItem>
                    <SelectItem value="value">Basic ...</SelectItem>
                    <SelectItem value="raw">{L("Base64 토큰만", "Base64 token only")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
        );

      case "extract_urls":
      case "extract_ips":
      case "extract_emails":
      case "extract_domains": {
        const descMap: Record<string, [string, string]> = {
          extract_urls: [
            "입력에서 중복 없는 HTTP/HTTPS URL을 한 줄씩 추출합니다.",
            "Extracts deduplicated HTTP/HTTPS URLs, one per line.",
          ],
          extract_ips: [
            "입력에서 중복 없는 IPv4 및 IPv6 주소를 추출합니다.",
            "Extracts deduplicated IPv4 and IPv6 addresses.",
          ],
          extract_emails: [
            "입력에서 중복 없는 이메일 주소를 추출합니다.",
            "Extracts deduplicated email addresses.",
          ],
          extract_domains: [
            "입력에서 중복 없는 도메인/호스트명을 추출합니다.",
            "Extracts deduplicated hostnames and FQDNs.",
          ],
        };
        const [koText, enText] = descMap[op];
        return <p className="text-xs text-muted-foreground">{L(koText, enText)}</p>;
      }

      case "extract_strings":
        return (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{L("최소 문자열 길이", "Minimum length")}</span>
            <Input
              type="number"
              min={1}
              value={step.minLen ?? 4}
              onChange={(e) => {
                const n = Number.parseInt(e.target.value, 10);
                updateStep(step.id, { minLen: Number.isNaN(n) ? 1 : Math.max(1, n) });
              }}
              className="font-mono tabular-nums"
              aria-label={L("최소 문자열 길이", "Extract strings min length")}
            />
          </div>
        );

      case "regex_extract":
        return (
          <div className="flex flex-col gap-2">
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("정규식 패턴", "Regex pattern")}</span>
              <Input
                value={step.pattern ?? ""}
                onChange={(e) => updateStep(step.id, { pattern: e.target.value })}
                placeholder={L("예: token=([A-Za-z0-9_-]+)", "e.g. token=([A-Za-z0-9_-]+)")}
                className="font-mono"
                aria-label={L("정규식 패턴", "Regex extract pattern")}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <label className="flex items-center justify-between gap-2 text-xs text-foreground cursor-pointer select-none">
                <span>{L("대소문자 구분", "Case sensitive")}</span>
                <Switch
                  checked={step.caseSensitive ?? true}
                  onCheckedChange={(checked) => updateStep(step.id, { caseSensitive: checked })}
                />
              </label>
              <label className="flex items-center justify-between gap-2 text-xs text-foreground cursor-pointer select-none">
                <span>{L("중복 결과 제거", "Unique matches only")}</span>
                <Switch
                  checked={Boolean(step.unique)}
                  onCheckedChange={(checked) => updateStep(step.id, { unique: checked })}
                />
              </label>
            </div>
          </div>
        );

      case "json_format":
      case "xml_pretty":
        return (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{L("모드", "Mode")}</span>
            <Select
              value={step.mode || "pretty"}
              onValueChange={(v) => updateStep(step.id, { mode: v })}
            >
              <SelectTrigger aria-label={L("포맷 모드", `${op} mode`)}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="pretty">{L("들여쓰기 정렬 (Pretty)", "Pretty")}</SelectItem>
                <SelectItem value="minify">{L("한 줄 축소 (Minify)", "Minify")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        );

      case "json_path":
        return (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{L("JSON Path 표현식", "JSON Path expression")}</span>
            <Input
              value={step.path ?? "$"}
              onChange={(e) => updateStep(step.id, { path: e.target.value })}
              placeholder="$.items[*].id"
              className="font-mono"
              aria-label={L("JSON Path 표현식", "JSON path expression")}
            />
          </div>
        );

      case "convert_charset":
        return (
          <div className="grid grid-cols-2 gap-2">
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("원본 문자셋", "From")}</span>
              <Select
                value={step.fromCharset || "UTF-8"}
                onValueChange={(v) => updateStep(step.id, { fromCharset: v })}
              >
                <SelectTrigger aria-label={L("원본 문자셋", "Source charset")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {CHARSET_LIST.map((cs) => (
                    <SelectItem key={cs} value={cs}>
                      {cs}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("대상 문자셋", "To")}</span>
              <Select
                value={step.toCharset || "UTF-8"}
                onValueChange={(v) => updateStep(step.id, { toCharset: v })}
              >
                <SelectTrigger aria-label={L("대상 문자셋", "Target charset")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {CHARSET_LIST.map((cs) => (
                    <SelectItem key={cs} value={cs}>
                      {cs}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
        );

      case "string_escape":
        return (
          <div className="grid grid-cols-2 gap-2">
            {renderDirectionSelect(step, L("문자열 이스케이프 방향", "String escape direction"))}
            {step.kind === "encode" && (
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("모드", "Mode")}</span>
                <Select
                  value={step.mode || "javascript"}
                  onValueChange={(v) => updateStep(step.id, { mode: v })}
                >
                  <SelectTrigger aria-label={L("문자열 이스케이프 모드", "String escape mode")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="javascript">JavaScript</SelectItem>
                    <SelectItem value="json">JSON</SelectItem>
                    <SelectItem value="unicode_all">{"Unicode \\uXXXX"}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
        );

      case "reverse":
        return (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{L("단위", "Unit")}</span>
            <Select
              value={step.mode || "chars"}
              onValueChange={(v) => updateStep(step.id, { mode: v })}
            >
              <SelectTrigger aria-label={L("역순 단위", "Reverse mode")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="chars">{L("문자 단위", "Characters")}</SelectItem>
                <SelectItem value="bytes">{L("바이트 단위", "Raw bytes")}</SelectItem>
                <SelectItem value="lines">{L("줄 순서", "Line order")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        );

      case "case_transform":
        return (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{L("변환 방식", "Case style")}</span>
            <Select
              value={step.mode || "upper"}
              onValueChange={(v) => updateStep(step.id, { mode: v })}
            >
              <SelectTrigger aria-label={L("대소문자 변환 방식", "Case transform style")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="upper">{L("대문자 (UPPER)", "UPPERCASE")}</SelectItem>
                <SelectItem value="lower">{L("소문자 (lower)", "lowercase")}</SelectItem>
                <SelectItem value="title">Title Case</SelectItem>
                <SelectItem value="camel">camelCase</SelectItem>
                <SelectItem value="snake">snake_case</SelectItem>
                <SelectItem value="kebab">kebab-case</SelectItem>
                <SelectItem value="swap">{L("대소문자 반전 (sWAP)", "Swap case")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        );

      case "find_replace":
        return (
          <div className="flex flex-col gap-2">
            <div className="grid grid-cols-2 gap-2">
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("찾을 내용", "Find")}</span>
                <Input
                  value={step.find ?? ""}
                  onChange={(e) => updateStep(step.id, { find: e.target.value })}
                  placeholder={L("검색어...", "Search...")}
                  className="font-mono"
                  aria-label={L("찾을 내용", "Find text")}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("치환할 내용", "Replace")}</span>
                <Input
                  value={step.replace ?? ""}
                  onChange={(e) => updateStep(step.id, { replace: e.target.value })}
                  placeholder={L("치환 문자열...", "Replacement...")}
                  className="font-mono"
                  aria-label={L("치환할 내용", "Replace text")}
                />
              </div>
            </div>
            <div className="flex flex-col gap-1.5">
              <label className="flex items-center justify-between gap-2 text-xs text-foreground cursor-pointer select-none">
                <span>{L("정규식 사용", "Regular expression")}</span>
                <Switch
                  checked={Boolean(step.isRegex)}
                  onCheckedChange={(checked) => updateStep(step.id, { isRegex: checked })}
                />
              </label>
              <label className="flex items-center justify-between gap-2 text-xs text-foreground cursor-pointer select-none">
                <span>{L("대소문자 구분", "Case sensitive")}</span>
                <Switch
                  checked={step.caseSensitive ?? true}
                  onCheckedChange={(checked) => updateStep(step.id, { caseSensitive: checked })}
                />
              </label>
            </div>
          </div>
        );

      case "split_join":
        return (
          <div className="grid grid-cols-2 gap-2">
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("분할 구분자", "Split delimiter")}</span>
              <Input
                value={step.splitDelim ?? ","}
                onChange={(e) => updateStep(step.id, { splitDelim: e.target.value })}
                placeholder=", or \n"
                className="font-mono"
                aria-label={L("분할 구분자", "Split delimiter")}
              />
            </div>
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("결합 구분자", "Join delimiter")}</span>
              <Input
                value={step.joinDelim ?? "\\n"}
                onChange={(e) => updateStep(step.id, { joinDelim: e.target.value })}
                placeholder="\n or ,"
                className="font-mono"
                aria-label={L("결합 구분자", "Join delimiter")}
              />
            </div>
          </div>
        );

      case "sort_unique":
        return (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{L("연산 모드", "Operation")}</span>
            <Select
              value={step.mode || "sort_asc"}
              onValueChange={(v) => updateStep(step.id, { mode: v })}
            >
              <SelectTrigger aria-label={L("정렬 및 중복 제거 모드", "Sort unique mode")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="sort_asc">{L("오름차순 정렬 (A → Z)", "Sort ascending")}</SelectItem>
                <SelectItem value="sort_desc">{L("내림차순 정렬 (Z → A)", "Sort descending")}</SelectItem>
                <SelectItem value="unique">{L("중복 줄 제거 (Unique)", "Deduplicate lines")}</SelectItem>
                <SelectItem value="line_count">{L("줄 수 집계", "Line count")}</SelectItem>
                <SelectItem value="word_count">{L("단어 수 집계", "Word count")}</SelectItem>
                <SelectItem value="char_count">{L("문자 수 집계", "Character count")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        );

      case "slice":
        return (
          <div className="@container">
            <div className="grid grid-cols-1 gap-1.5 @[280px]:grid-cols-2 @[360px]:grid-cols-3">
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("시작", "Start")}</span>
                <Input
                  type="number"
                  value={step.start ?? 0}
                  onChange={(e) => {
                    const n = Number.parseInt(e.target.value, 10);
                    updateStep(step.id, { start: Number.isNaN(n) ? 0 : n });
                  }}
                  className="font-mono tabular-nums"
                  aria-label={L("슬라이스 시작", "Slice start")}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("길이", "Length")}</span>
                <Input
                  type="number"
                  min={0}
                  value={step.length ?? ""}
                  onChange={(e) => {
                    const raw = e.target.value.trim();
                    if (!raw) {
                      updateStep(step.id, { length: undefined });
                      return;
                    }
                    const n = Number.parseInt(raw, 10);
                    updateStep(step.id, { length: Number.isNaN(n) ? undefined : Math.max(0, n) });
                  }}
                  placeholder={L("끝까지", "All")}
                  className="font-mono tabular-nums"
                  aria-label={L("슬라이스 길이", "Slice length")}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">{L("단위", "Unit")}</span>
                <Select
                  value={step.unit || "chars"}
                  onValueChange={(v) => updateStep(step.id, { unit: v })}
                >
                  <SelectTrigger aria-label={L("슬라이스 단위", "Slice unit")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="chars">{L("문자", "Chars")}</SelectItem>
                    <SelectItem value="bytes">{L("바이트", "Bytes")}</SelectItem>
                    <SelectItem value="lines">{L("줄", "Lines")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          </div>
        );

      case "unix_timestamp": {
        const modeVal =
          step.mode === "iso_only" || step.mode === "to_unix" || step.mode === "to_unix_ms"
            ? step.mode
            : step.kind === "encode"
              ? "to_unix"
              : "to_iso";
        return (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{L("변환 방향", "Conversion")}</span>
            <Select
              value={modeVal}
              onValueChange={(v) =>
                updateStep(step.id, {
                  kind: v === "to_unix" || v === "to_unix_ms" ? "encode" : "decode",
                  mode: v,
                })
              }
            >
              <SelectTrigger aria-label={L("Unix 타임스탬프 변환 방향", "Unix timestamp direction")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="to_iso">
                  {L("Unix → ISO 8601 + 로컬 + 상대 시각", "Timestamp → ISO + Local + Relative")}
                </SelectItem>
                <SelectItem value="iso_only">
                  {L("Unix → ISO 8601 UTC만", "Timestamp → ISO 8601 UTC only")}
                </SelectItem>
                <SelectItem value="to_unix">
                  {L("ISO 8601 → Unix (초)", "ISO 8601 → Unix seconds")}
                </SelectItem>
                <SelectItem value="to_unix_ms">
                  {L("ISO 8601 → Unix (밀리초)", "ISO 8601 → Unix milliseconds")}
                </SelectItem>
              </SelectContent>
            </Select>
            {(modeVal === "iso_only" || modeVal === "to_iso") && (
              <Select value={step.unit ?? "auto"} onValueChange={(unit) => updateStep(step.id, { unit })}>
                <SelectTrigger aria-label={L("입력 시간 단위", "Input time unit")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="auto">{L("단위 자동 감지", "Detect unit")}</SelectItem>
                  <SelectItem value="s">{L("초", "Seconds")}</SelectItem>
                  <SelectItem value="ms">{L("밀리초", "Milliseconds")}</SelectItem>
                </SelectContent>
              </Select>
            )}
          </div>
        );
      }

      case "number_base": {
        const { fromRadix, toRadix } = getNumberBasePair(step);
        return (
          <div className="grid grid-cols-2 gap-2">
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("입력 진법 (2..36)", "From radix (2..36)")}</span>
              <Select
                value={String(fromRadix)}
                onValueChange={(v) => {
                  const nextFrom = Number.parseInt(v, 10) || 10;
                  updateStep(step.id, {
                    fromRadix: nextFrom,
                    toRadix,
                    mode: numberBaseToMode(nextFrom, toRadix),
                    params: { ...(step.params ?? {}), fromBase: String(nextFrom), toBase: String(toRadix) },
                  });
                }}
              >
                <SelectTrigger aria-label={L("입력 진법", "Number base from")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {RADIX_VALUES.map((r) => (
                    <SelectItem key={r} value={String(r)}>
                      {radixLabel(r, isKo)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">{L("출력 진법 (2..36)", "To radix (2..36)")}</span>
              <Select
                value={String(toRadix)}
                onValueChange={(v) => {
                  const nextTo = Number.parseInt(v, 10) || 16;
                  updateStep(step.id, {
                    fromRadix,
                    toRadix: nextTo,
                    mode: numberBaseToMode(fromRadix, nextTo),
                    params: { ...(step.params ?? {}), fromBase: String(fromRadix), toBase: String(nextTo) },
                  });
                }}
              >
                <SelectTrigger aria-label={L("출력 진법", "Number base to")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {RADIX_VALUES.map((r) => (
                    <SelectItem key={r} value={String(r)}>
                      {radixLabel(r, isKo)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
        );
      }

      case "file_magic":
        return (
          <p className="text-xs text-muted-foreground">
            {L(
              "원본 바이너리, Hex 또는 Base64 입력에서 PNG/JPEG/PDF/ZIP/Gzip/ELF/PE/Mach-O/SQLite/PEM 시그니처를 탐지합니다.",
              "Detects PNG, JPEG, PDF, ZIP, Gzip, ELF, PE, Mach-O, SQLite, PEM, JWT, JSON, and XML headers.",
            )}
          </p>
        );

      case "byte_frequency":
        return (
          <p className="text-xs text-muted-foreground">
            {L(
              "전체 바이트 수, 고유 바이트 수, 섀넌 엔트로피 및 상위 16개 빈도 바이트 히스토그램을 계산합니다.",
              "Reports byte count, unique byte count, Shannon entropy, and top 16 byte frequencies.",
            )}
          </p>
        );
    }
  };

  const isSearchingPalette = paletteQuery.trim().length > 0;
  const paletteBadgeText = isSearchingPalette
    ? `${filteredPalette.length}/${PALETTE_ITEMS.length}`
    : isKo
      ? `${PALETTE_ITEMS.length}종`
      : String(PALETTE_ITEMS.length);

  return (
    <div className="flex h-full flex-col overflow-hidden bg-background">
      <DynamicTabStrip
        tabs={tabs.map((tab) => ({ id: tab.id, title: tab.title }))}
        activeId={active.id}
        onSelect={onSelectTab}
        onAdd={onAddTab}
        onClose={onCloseTab}
        onRename={(id, title) => onUpdateTab(id, { title })}
      />

      <div className="flex flex-1 min-h-0 overflow-hidden">
        <span className="sr-only" role="status" aria-live="polite">
          {liveStatus}
        </span>
        <div className="flex-1 min-w-0">
          <ResizablePanelGroup direction="horizontal" className="h-full min-h-0">
            {/* Pane 1: Categorized Decoder Operations Palette */}
            {paletteOpen && (
              <>
                <ResizablePanel
                  id="decoder-palette"
                  order={1}
                  defaultSize={24}
                  minSize={18}
                  maxSize={34}
                >
                  <aside
                    aria-label={t("decoder.operationsPalette")}
                    className="flex h-full min-h-0 flex-col bg-card"
                  >
                    <div className="flex h-9 shrink-0 items-center justify-between gap-1.5 border-b border-border bg-[var(--chrome)] px-2.5">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <span className="truncate text-xs font-semibold text-foreground">
                          {t("decoder.operationsPalette")}
                        </span>
                        <Badge variant="secondary" className="font-mono tabular-nums">
                          {paletteBadgeText}
                        </Badge>
                      </div>
                      <div className="flex shrink-0 items-center gap-0.5">
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          onClick={toggleAllCategories}
                          aria-label={
                            allCategoriesOpen
                              ? L("모든 카테고리 접기", "Collapse all categories")
                              : L("모든 카테고리 펼치기", "Expand all categories")
                          }
                          title={
                            allCategoriesOpen
                              ? L("모든 카테고리 접기", "Collapse all categories")
                              : L("모든 카테고리 펼치기", "Expand all categories")
                          }
                        >
                          {allCategoriesOpen ? (
                            <ChevronsDownUp className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronsUpDown className="h-3.5 w-3.5" />
                          )}
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => setPaletteOpen(false)}
                          aria-label={L("팔레트 숨기기", "Hide operations palette")}
                          title={L("팔레트 숨기기", "Hide operations palette")}
                        >
                          <PanelLeftClose className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>

                    {/* Instant Search Bar */}
                    <div className="shrink-0 border-b border-border bg-card p-2">
                      <div className="relative">
                        <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-muted-foreground" />
                        <Input
                          value={paletteQuery}
                          onChange={(e) => setPaletteQuery(e.target.value)}
                          placeholder={t("decoder.searchOps")}
                          aria-label={t("decoder.searchOps")}
                          className="pl-7 pr-7"
                        />
                        {paletteQuery && (
                          <button
                            type="button"
                            onClick={() => setPaletteQuery("")}
                            aria-label={t("common.clear")}
                            className="absolute right-1.5 top-1.5 inline-flex h-5 w-5 items-center justify-center rounded-xs text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    </div>

                    {/* 8 Collapsible Operation Categories */}
                    <div className="flex-1 overflow-y-auto p-1.5">
                      {PALETTE_CATEGORIES.map((category) => {
                        const items = filteredPalette.filter((o) => o.category === category.id);
                        if (items.length === 0) return null;
                        const CatIcon = category.icon;
                        const expanded = isSearchingPalette || openCategories[category.id];
                        const categoryLabel = isKo ? category.labelKo : category.labelEn;
                        return (
                          <div key={category.id} className="mb-1 last:mb-0">
                            <button
                              type="button"
                              aria-expanded={expanded}
                              title={categoryLabel}
                              onClick={() =>
                                setOpenCategories((prev) => ({
                                  ...prev,
                                  [category.id]: !prev[category.id],
                                }))
                              }
                              className="flex w-full items-center justify-between gap-1.5 rounded-sm bg-muted/50 px-2 py-1.5 text-left text-xs font-semibold text-foreground transition-colors hover:bg-accent cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              <span className="flex min-w-0 items-center gap-1.5">
                                {expanded ? (
                                  <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                                ) : (
                                  <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                                )}
                                <CatIcon className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                                <span className="truncate" title={categoryLabel}>
                                  {categoryLabel}
                                </span>
                              </span>
                              <Badge variant="secondary" className="font-mono tabular-nums shrink-0">
                                {items.length}
                              </Badge>
                            </button>

                            {expanded && (
                              <div className="mt-0.5 flex flex-col gap-0.5 pl-1">
                                {items.map((item) => {
                                  const label = isKo ? item.labelKo : item.labelEn;
                                  const desc = isKo ? item.descKo : item.descEn;
                                  return (
                                    <button
                                      key={item.id}
                                      type="button"
                                      onClick={() => addPaletteItem(item)}
                                      title={desc}
                                      className="group flex w-full items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-left transition-colors hover:bg-accent hover:text-accent-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                    >
                                      <div className="min-w-0 flex-1">
                                        <div className="truncate text-xs font-medium text-foreground">
                                          {label}
                                        </div>
                                        {isSearchingPalette && (
                                          <div className="truncate text-xs text-muted-foreground">
                                            {desc}
                                          </div>
                                        )}
                                      </div>
                                      <span
                                        aria-hidden="true"
                                        className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-xs text-muted-foreground opacity-60 transition-opacity group-hover:bg-primary group-hover:text-primary-foreground group-hover:opacity-100"
                                      >
                                        <Plus className="h-3 w-3" />
                                      </span>
                                    </button>
                                  );
                                })}
                              </div>
                            )}
                          </div>
                        );
                      })}

                      {filteredPalette.length === 0 && (
                        <div className="rounded-md border border-dashed border-border px-3 py-6 text-center text-xs text-muted-foreground">
                          {isKo
                            ? `"${paletteQuery}"와 일치하는 연산이 없습니다.`
                            : `No operations match "${paletteQuery}".`}
                        </div>
                      )}
                    </div>
                  </aside>
                </ResizablePanel>
                <ResizableHandle />
              </>
            )}

            {/* Pane 2: Live Recipe Pipeline */}
            <ResizablePanel
              id="decoder-recipe"
              order={2}
              defaultSize={paletteOpen ? 28 : 32}
              minSize={20}
              maxSize={42}
            >
              <section
                aria-label={t("decoder.recipe")}
                className="flex h-full min-h-0 flex-col bg-card"
              >
                {/* Recipe Header */}
                <div className="flex h-9 shrink-0 items-center justify-between gap-1.5 border-b border-border bg-[var(--chrome)] px-2.5">
                  <div className="flex min-w-0 items-center gap-1.5">
                    {!paletteOpen && (
                      <Button
                        variant="secondary"
                        size="icon-xs"
                        onClick={() => setPaletteOpen(true)}
                        aria-label={L("팔레트 펼치기", "Show operations palette")}
                        title={L("팔레트 펼치기", "Show operations palette")}
                      >
                        <PanelLeftOpen className="h-3.5 w-3.5" />
                      </Button>
                    )}
                    <span className="truncate text-xs font-semibold text-foreground">
                      {t("decoder.recipe")}
                    </span>
                    <Badge variant="secondary" className="font-mono tabular-nums">
                      {enabledStepCount}/{active.steps.length}
                    </Badge>
                  </div>

                  <div className="flex shrink-0 items-center gap-0.5">
                    <Button
                      variant={decodingSelection ? "secondary" : "ghost"}
                      size="icon-xs"
                      aria-pressed={decodingSelection}
                      aria-label={t("decoder.decodeSelection")}
                      title={t("decoder.decodeSelection")}
                      onClick={() => setDecodingSelection((v) => !v)}
                      className={cn(
                        decodingSelection &&
                          "border border-foreground/35 text-foreground",
                      )}
                    >
                      <TextCursorInput className="h-3.5 w-3.5" />
                    </Button>

                    <Button
                      variant={savingRecipe ? "secondary" : "ghost"}
                      size="icon-xs"
                      aria-pressed={savingRecipe}
                      aria-label={t("decoder.saveRecipe")}
                      title={t("decoder.saveRecipe")}
                      disabled={active.steps.length === 0}
                      onClick={() => {
                        setRecipeSaveError(null);
                        setSavingRecipe((v) => !v);
                      }}
                    >
                      <Save className="h-3.5 w-3.5" />
                    </Button>

                    <Button
                      variant="ghost"
                      size="icon-xs"
                      aria-label={t("decoder.reverseRecipe")}
                      title={t("decoder.reverseRecipe")}
                      disabled={active.steps.length === 0}
                      onClick={reverseRecipe}
                    >
                      <ArrowUpDown className="h-3.5 w-3.5" />
                    </Button>

                    <span aria-hidden="true" className="mx-0.5 h-3.5 w-px bg-border" />

                    <Button
                      variant="ghost"
                      size="icon-xs"
                      aria-label={t("decoder.clearRecipe")}
                      title={t("decoder.clearRecipe")}
                      disabled={active.steps.length === 0}
                      onClick={clearRecipe}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>

                {/* Smart Decode / Auto-suggest action bar */}
                <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-border bg-muted/30 px-2.5 py-1.5">
                  <Button
                    variant="default"
                    size="xs"
                    onClick={runSmartDecode}
                    title={`${t("decoder.smartDecode")} (${formatShortcut("Mod+Shift+D")})`}
                  >
                    <Sparkles className="h-3.5 w-3.5" /> {t("decoder.smartDecode")}
                  </Button>
                  {analysisDto && analysisDto.suggestedSteps.length > 0 && (
                    <Button
                      variant="outline"
                      size="xs"
                      onClick={applySuggestedSteps}
                      title={analysisDto.recognizedEncoding.join(" → ")}
                      className="border-border bg-secondary text-foreground"
                    >
                      <Plus className="h-3 w-3" /> {analysisDto.recognizedEncoding[0]}
                    </Button>
                  )}
                </div>

                {/* Recipe Pipeline Body */}
                <div className="flex-1 overflow-y-auto p-2.5 flex flex-col gap-2">
                  {pipelineError && (
                    <div
                      role="alert"
                      className="flex items-start justify-between gap-2 rounded-sm border border-[var(--err-border)] bg-[var(--err-bg)] px-2.5 py-1.5 text-xs text-[var(--err-fg)]"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="font-medium">{t("decoder.pipelineFailed")}</div>
                        <div className="mt-0.5 break-words opacity-90">{pipelineError}</div>
                      </div>
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        aria-label={t("common.close")}
                        onClick={() => setPipelineError(null)}
                        className="shrink-0 text-[var(--err-fg)] hover:bg-[var(--err-bg)]"
                      >
                        <X className="h-3 w-3" />
                      </Button>
                    </div>
                  )}

                  {clearedRecipeUndo && clearedRecipeUndo.tabId === active.id && (
                    <div
                      role="status"
                      className="flex items-center justify-between gap-2 rounded-sm border border-border bg-secondary/60 px-2.5 py-1.5 text-xs"
                    >
                      <span className="truncate text-foreground">
                        {t("decoder.recipeUndoCleared")}
                      </span>
                      <div className="flex shrink-0 items-center gap-1">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={undoClearRecipe}
                        >
                          {t("common.undo")}
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          aria-label={t("common.close")}
                          onClick={() => setClearedRecipeUndo(null)}
                        >
                          <X className="h-3 w-3" />
                        </Button>
                      </div>
                    </div>
                  )}

                  {decodingSelection && (
                    <div
                      role="status"
                      className="flex items-center justify-between gap-2 rounded-sm border border-border bg-secondary/60 px-2.5 py-1.5 text-xs"
                    >
                      <span className="text-foreground font-medium">
                        {t("decoder.decodeSelection")}
                      </span>
                      <span className="font-mono text-muted-foreground tabular-nums">
                        {inputSelection.length > 0
                          ? t("common.bytes", { count: formatNumber(selectionByteLen) })
                          : L("입력에서 영역을 드래그하세요", "Highlight text in Input")}
                      </span>
                    </div>
                  )}

                  {savingRecipe && active.steps.length > 0 && (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        commitSaveRecipe();
                      }}
                      className="flex flex-col gap-1.5 rounded-md border border-border bg-muted/40 p-2"
                    >
                      <div className="flex items-center gap-1.5">
                        <Input
                          ref={recipeNameInputRef}
                          autoFocus
                          value={recipeNameDraft}
                          onChange={(e) => {
                            setRecipeNameDraft(e.target.value);
                            if (recipeSaveError) setRecipeSaveError(null);
                          }}
                          placeholder={L("레시피 이름...", "Recipe name...")}
                          aria-label={t("decoder.saveRecipe")}
                          aria-invalid={Boolean(recipeSaveError)}
                        />
                        <Button
                          type="submit"
                          variant="default"
                          size="xs"
                        >
                          {t("common.save")}
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-xs"
                          aria-label={t("common.cancel")}
                          onClick={() => {
                            setSavingRecipe(false);
                            setRecipeNameDraft("");
                            setRecipeSaveError(null);
                          }}
                        >
                          <X className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                      {recipeSaveError && (
                        <p role="alert" className="text-xs text-[var(--err-fg)]">
                          {recipeSaveError}
                        </p>
                      )}
                    </form>
                  )}

                  {activeSmart && (
                    <div
                      role="status"
                      className="flex items-center justify-between gap-2 rounded-sm border border-border bg-secondary/60 px-2.5 py-1.5 text-xs"
                    >
                      <span className="truncate text-foreground">{activeSmart.note}</span>
                      <div className="flex shrink-0 items-center gap-1">
                        {activeSmart.suggestedSteps.length > 0 && (
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => {
                              setClearedRecipeUndo(null);
                              onUpdateTab(active.id, {
                                steps: [
                                  ...active.steps,
                                  ...activeSmart.suggestedSteps.map((s) => ({
                                    ...s,
                                    id: makeStepId(),
                                  })),
                                ],
                              });
                              setSmartNote(null);
                            }}
                          >
                            <Plus className="h-3 w-3" /> {t("decoder.addStep")}
                          </Button>
                        )}
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          aria-label={t("common.close")}
                          onClick={() => setSmartNote(null)}
                        >
                          <X className="h-3 w-3" />
                        </Button>
                      </div>
                    </div>
                  )}

                  {active.steps.length === 0 ? (
                    <div className="rounded-md border border-dashed border-border bg-background/40 px-3 py-6 text-center flex flex-col gap-1.5">
                      <p className="text-xs font-medium text-foreground">
                        {t("decoder.emptyRecipe")}
                      </p>
                      <p className="text-xs text-muted-foreground">
                        {t("decoder.magicHint")}
                      </p>
                    </div>
                  ) : (
                    active.steps.map((step, idx) => {
                      const meta = describeStepHeader(step, isKo);
                      const collapsed = Boolean(collapsedSteps[step.id]);
                      return (
                        <div
                          key={step.id}
                          className={cn(
                            "rounded-md border border-border bg-background/60 overflow-hidden transition-opacity",
                            !step.enabled && "opacity-55",
                          )}
                        >
                          <div className="flex flex-col gap-0.5 border-b border-border/60 bg-muted/40 px-2 py-1.5">
                            <div className="flex items-center justify-between gap-1">
                              <button
                                type="button"
                                aria-expanded={!collapsed}
                                onClick={() =>
                                  setCollapsedSteps((prev) => ({
                                    ...prev,
                                    [step.id]: !prev[step.id],
                                  }))
                                }
                                title={`${idx + 1}. ${meta.title}`}
                                className="flex min-w-0 flex-1 items-center gap-1.5 text-left text-xs cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs"
                              >
                                {collapsed ? (
                                  <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                                ) : (
                                  <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                                )}
                                <span className="truncate font-semibold text-foreground tabular-nums">
                                  {idx + 1}. {meta.title}
                                </span>
                              </button>

                              <div className="flex shrink-0 items-center gap-0.5">
                                <Button
                                  variant={step.enabled ? "secondary" : "ghost"}
                                  size="icon-xs"
                                  aria-pressed={step.enabled}
                                  aria-label={
                                    step.enabled ? t("decoder.stepEnabled") : t("decoder.stepDisabled")
                                  }
                                  title={
                                    step.enabled
                                      ? L("단계 비활성화 (통과)", "Disable step (pass through)")
                                      : L("단계 활성화", "Enable step")
                                  }
                                  onClick={() => updateStep(step.id, { enabled: !step.enabled })}
                                >
                                  {step.enabled ? (
                                    <Eye className="h-3.5 w-3.5" />
                                  ) : (
                                    <EyeOff className="h-3.5 w-3.5" />
                                  )}
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  aria-label={t("common.up")}
                                  title={t("common.up")}
                                  disabled={idx === 0}
                                  onClick={() => moveStep(idx, -1)}
                                >
                                  <ArrowUp className="h-3.5 w-3.5" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  aria-label={t("common.down")}
                                  title={t("common.down")}
                                  disabled={idx === active.steps.length - 1}
                                  onClick={() => moveStep(idx, 1)}
                                >
                                  <ArrowDown className="h-3.5 w-3.5" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  aria-label={t("common.remove")}
                                  title={t("common.remove")}
                                  onClick={() =>
                                    onUpdateTab(active.id, {
                                      steps: active.steps.filter((s) => s.id !== step.id),
                                    })
                                  }
                                >
                                  <X className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            </div>
                            {meta.summary && (
                              <div
                                title={meta.summary}
                                className="truncate pl-5 text-xs text-muted-foreground"
                              >
                                {meta.summary}
                              </div>
                            )}
                          </div>

                          {!collapsed && (
                            <div className="@container p-2.5">{renderStepControls(step)}</div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              </section>
            </ResizablePanel>
            <ResizableHandle />

            {/* Pane 3: Dual Input / Output Editors */}
            <ResizablePanel
              id="decoder-io"
              order={3}
              defaultSize={paletteOpen ? 48 : 68}
              minSize={30}
            >
              {layoutMode === "tabs" ? (
                <div className="flex h-full min-h-0 flex-col bg-card">
                  <div className="flex h-9 shrink-0 items-center justify-between border-b border-border bg-background/60 px-2">
                    <div
                      className="flex h-full items-center gap-1"
                      role="tablist"
                      aria-label={t("editor.messageViews")}
                    >
                      {(["input", "output"] as const).map((tabKey) => {
                        const isSelected = combinedTab === tabKey;
                        const labelText =
                          tabKey === "input" ? t("decoder.input") : t("decoder.output");
                        return (
                          <button
                            key={tabKey}
                            ref={(el) => {
                              combinedTabRefs.current[tabKey] = el;
                            }}
                            type="button"
                            role="tab"
                            aria-selected={isSelected}
                            tabIndex={isSelected ? 0 : -1}
                            onClick={() => setCombinedTab(tabKey)}
                            onKeyDown={(e) => {
                              if (
                                e.key === "ArrowLeft" ||
                                e.key === "ArrowRight" ||
                                e.key === "Home" ||
                                e.key === "End"
                              ) {
                                e.preventDefault();
                                const next =
                                  e.key === "Home"
                                    ? "input"
                                    : e.key === "End"
                                      ? "output"
                                      : tabKey === "input"
                                        ? "output"
                                        : "input";
                                setCombinedTab(next);
                                combinedTabRefs.current[next]?.focus();
                              }
                            }}
                            className={cn(
                              "relative inline-flex h-full items-center px-3 text-xs font-semibold cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                              isSelected
                                ? "text-foreground"
                                : "text-muted-foreground hover:text-foreground",
                            )}
                          >
                            {labelText}
                            {isSelected && (
                              <span className="absolute inset-x-1 bottom-0 h-0.5 rounded-full bg-primary" />
                            )}
                          </button>
                        );
                      })}
                    </div>
                    <div className="flex items-center gap-1.5">
                      {promoteOutputButton}
                      {layoutToggle}
                    </div>
                  </div>
                  <div className="flex-1 min-h-0">
                    {combinedTab === "input" ? (
                      <DecoderEditorPane
                        role="input"
                        label={t("decoder.input")}
                        value={active.input}
                        editable
                        hideTitleHeader
                        onChange={(next) => onUpdateTab(active.id, { input: next })}
                        onClear={() => onUpdateTab(active.id, { input: "" })}
                        onSelectionChange={setInputSelection}
                        selectionBadge={selectionBadge}
                      />
                    ) : (
                      <DecoderEditorPane
                        role="output"
                        label={t("decoder.output")}
                        value={output}
                        hideTitleHeader
                        onClear={() => setOutput("")}
                      />
                    )}
                  </div>
                </div>
              ) : (
                <ResizablePanelGroup
                  direction={layoutMode === "side" ? "horizontal" : "vertical"}
                  className="h-full min-h-0"
                >
                  <ResizablePanel defaultSize={50} minSize={20}>
                    <DecoderEditorPane
                      role="input"
                      label={t("decoder.input")}
                      value={active.input}
                      editable
                      onChange={(next) => onUpdateTab(active.id, { input: next })}
                      onClear={() => onUpdateTab(active.id, { input: "" })}
                      onSelectionChange={setInputSelection}
                      headerRightExtra={layoutToggle}
                      selectionBadge={selectionBadge}
                    />
                  </ResizablePanel>
                  <ResizableHandle />
                  <ResizablePanel defaultSize={50} minSize={20}>
                    <DecoderEditorPane
                      role="output"
                      label={t("decoder.output")}
                      value={output}
                      onClear={() => setOutput("")}
                      headerLeftExtra={promoteOutputButton}
                    />
                  </ResizablePanel>
                </ResizablePanelGroup>
              )}
            </ResizablePanel>
          </ResizablePanelGroup>
        </div>

        {/* Far-right Dock Rail: Library | Analysis */}
        <RightRailDock
          defaultOpenId={null}
          widthClass="w-[300px] xl:w-[340px] max-w-[34vw]"
          onOpenSettings={() => onOpenSettings("ui.sidepanel")}
          tabs={[
            {
              id: "library",
              label: t("decoder.library"),
              icon: <BookOpen />,
              content: (
                <div className="flex flex-col gap-3 p-3">
                  {/* Filter pills */}
                  <div
                    className="flex flex-wrap items-center gap-1"
                    role="group"
                    aria-label={t("decoder.library")}
                  >
                    {(
                      [
                        { id: "all", label: t("decoder.allCategories") },
                        { id: "saved", label: t("decoder.savedRecipes") },
                        { id: "template", label: t("decoder.attackTemplates") },
                      ] as const
                    ).map((pill) => (
                      <Button
                        key={pill.id}
                        variant={libraryFilter === pill.id ? "default" : "outline"}
                        size="xs"
                        aria-pressed={libraryFilter === pill.id}
                        onClick={() => setLibraryFilter(pill.id)}
                      >
                        {pill.label}
                      </Button>
                    ))}
                  </div>

                  {/* Search input */}
                  <div className="relative">
                    <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-muted-foreground" />
                    <Input
                      value={librarySearch}
                      onChange={(e) => setLibrarySearch(e.target.value)}
                      placeholder={L("레시피 및 템플릿 검색...", "Search recipes and templates...")}
                      aria-label={t("common.search")}
                      className="pl-7"
                    />
                  </div>

                  {deletedSavedRecipeUndo && (
                    <div
                      role="status"
                      className="flex items-center justify-between gap-2 rounded-sm border border-border bg-secondary/60 px-2.5 py-1.5 text-xs"
                    >
                      <span className="truncate text-foreground">
                        {L(
                          `삭제됨: ${deletedSavedRecipeUndo.entry.name}`,
                          `Deleted: ${deletedSavedRecipeUndo.entry.name}`,
                        )}
                      </span>
                      <div className="flex shrink-0 items-center gap-1">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={undoDeleteSavedRecipe}
                        >
                          {t("common.undo")}
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          aria-label={t("common.close")}
                          onClick={() => setDeletedSavedRecipeUndo(null)}
                        >
                          <X className="h-3 w-3" />
                        </Button>
                      </div>
                    </div>
                  )}

                  {/* Recipe list */}
                  {combinedLibrary.length === 0 ? (
                    <div className="rounded-md border border-dashed border-border bg-background/40 px-3 py-6 text-center text-xs text-muted-foreground">
                      {libraryFilter === "saved" && savedRecipes.length === 0
                        ? L(
                            "저장된 레시피가 없습니다. 레시피 상단 저장 버튼으로 저장하세요.",
                            "No saved recipes yet. Build a recipe and click Save in the Recipe header.",
                          )
                        : L("일치하는 레시피가 없습니다.", "No matching recipes found.")}
                    </div>
                  ) : (
                    <div className="flex flex-col gap-2">
                      {combinedLibrary.map((entry) => {
                        const title = isKo && entry.nameKo ? entry.nameKo : entry.name;
                        const desc = isKo && entry.descriptionKo ? entry.descriptionKo : entry.description;
                        return (
                          <div
                            key={entry.id}
                            className="rounded-md border border-border bg-background/60 p-2.5 flex flex-col gap-2"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <span className="truncate text-xs font-semibold text-foreground">
                                  {title}
                                </span>
                                <Badge variant="secondary" className="shrink-0">
                                  {entry.kind === "saved"
                                    ? L("저장됨", "Saved")
                                    : L("템플릿", "Template")}
                                </Badge>
                              </div>
                              <p className="mt-0.5 text-xs text-muted-foreground">{desc}</p>
                            </div>

                            <div className="flex items-center justify-between gap-1 pt-1 border-t border-border/50">
                              <span className="font-mono text-xs text-muted-foreground tabular-nums">
                                {isKo
                                  ? `${entry.steps.length}단계`
                                  : `${entry.steps.length} ${entry.steps.length === 1 ? "step" : "steps"}`}
                              </span>
                              <div className="flex items-center gap-1">
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() => useLibraryEntry(entry)}
                                >
                                  {t("common.apply")}
                                </Button>
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() => duplicateLibraryEntry(entry)}
                                >
                                  {t("common.duplicate")}
                                </Button>
                                {entry.kind === "saved" && (
                                  <Button
                                    variant="ghost"
                                    size="icon-xs"
                                    aria-label={t("common.delete")}
                                    title={t("common.delete")}
                                    onClick={() => deleteSavedRecipe(entry.id)}
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />
                                  </Button>
                                )}
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              ),
            },
            {
              id: "analysis",
              label: t("decoder.analysis"),
              icon: <BarChart3 />,
              content: (
                <div className="flex flex-col gap-3 p-3 text-xs">
                  <div className="flex flex-col gap-0.5">
                    <h3 className="text-xs font-semibold text-foreground">
                      {t("decoder.whatInputContains")}
                    </h3>
                    <p className="text-xs text-muted-foreground tabular-nums">
                      {decodingSelection
                        ? L("선택 영역", "Selection")
                        : L("전체 입력", "All of Input")}{" "}
                      {"\u00B7"}{" "}
                      {t("common.bytes", { count: formatNumber(analysisDto?.byteCount ?? 0) })}
                    </p>
                  </div>

                  {/* Recognized encoding */}
                  <div className="rounded-md border border-border bg-background/60 p-2.5 flex flex-col gap-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-foreground">
                        {t("decoder.recognizedEncoding")}
                      </span>
                      {analysisDto && analysisDto.suggestedSteps.length > 0 && (
                        <Button variant="default" size="xs" onClick={applySuggestedSteps}>
                          {t("decoder.useAsRecipe")}
                        </Button>
                      )}
                    </div>

                    {analysisDto && analysisDto.recognizedEncoding.length > 0 ? (
                      <div className="flex flex-wrap gap-1.5">
                        {analysisDto.recognizedEncoding.map((enc) => (
                          <Badge
                            key={enc}
                            variant="outline"
                            className="border-border bg-secondary text-foreground"
                          >
                            {enc}
                          </Badge>
                        ))}
                      </div>
                    ) : (
                      <span className="text-xs text-muted-foreground">
                        {L(
                          "감지된 알려진 인코딩 시그니처가 없습니다.",
                          "No known encoding signature detected.",
                        )}
                      </span>
                    )}
                  </div>

                  {/* Statistics table */}
                  <div className="rounded-md border border-border bg-background/60 overflow-hidden">
                    <div className="border-b border-border bg-muted/50 px-2.5 py-1.5 text-xs font-semibold text-foreground">
                      {t("decoder.statistics")}
                    </div>
                    <table className="w-full text-left text-xs tabular-nums">
                      <tbody className="divide-y divide-border/60">
                        <tr>
                          <td className="px-2.5 py-2 text-muted-foreground w-[112px]">
                            {L("길이", "Length")}
                          </td>
                          <td className="px-2.5 py-2 font-mono text-foreground">
                            {t("common.bytes", { count: formatNumber(analysisDto?.byteCount ?? 0) })}
                            {" "}
                            <span className="text-muted-foreground">
                              ({formatNumber(analysisDto?.charCount ?? 0)}{" "}
                              {L("문자", "chars")})
                            </span>
                          </td>
                        </tr>
                        <tr>
                          <td className="px-2.5 py-2 text-muted-foreground align-top">
                            {t("decoder.entropy")}
                          </td>
                          <td className="px-2.5 py-2">
                            <div className="font-mono text-foreground">
                              {(analysisDto?.bitsPerByte ?? 0).toFixed(2)}{" "}
                              {L("비트/바이트", "bits per byte")}
                            </div>
                            <div className="text-xs text-muted-foreground mt-0.5">
                              {localizeEntropyAssessment(analysisDto?.entropyAssessment, isKo)}
                            </div>
                          </td>
                        </tr>
                        <tr>
                          <td className="px-2.5 py-2 text-muted-foreground">
                            {t("decoder.printable")}
                          </td>
                          <td className="px-2.5 py-2 font-mono text-foreground">
                            {Math.round(analysisDto?.printableAsciiPercent ?? 0)}%
                          </td>
                        </tr>
                        <tr>
                          <td className="px-2.5 py-2 text-muted-foreground">
                            {t("decoder.utf8")}
                          </td>
                          <td className="px-2.5 py-2">
                            {analysisDto?.validUtf8 ?? true ? (
                              <span className="font-medium text-[var(--ok-fg)]">
                                {t("decoder.validUtf8")}
                              </span>
                            ) : (
                              <span className="font-medium text-[var(--err-fg)]">
                                {t("decoder.invalidUtf8")}
                              </span>
                            )}
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                </div>
              ),
            },
          ]}
        />
      </div>
    </div>
  );
}
