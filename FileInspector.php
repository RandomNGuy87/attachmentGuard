<?php

/**
 * @file FileInspector.php
 *
 * Distributed under the GNU GPL v3.
 *
 * @class FileInspector
 *
 * @brief Diz se um arquivo traz código executável. Só lê: não extrai para o
 *  disco, não executa e não acessa a rede.
 */

namespace APP\plugins\generic\attachmentGuard;

class FileInspector
{
    private const PROGRAMS = 'exe|com|scr|pif|bat|cmd|msi|msp|dll|cpl|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|jar|lnk|reg'
        . '|scf|chm|url|app|dmg|pkg|command|sh|apk|iso|img|vhd|vhdx|xll|php|phtml|phar';
    private const MACROS = 'docm|dotm|xlsm|xltm|xlam|pptm|potm|ppsm|ppam';
    private const ARCHIVES = 'zip|zipx|rar|7z|cab|ace|arj|gz|tgz|bz2|xz|zst|tar';

    /**
     * Relações do Office que buscam conteúdo da internet ao abrir o arquivo. Ficam de fora, por serem
     * comuns em artigos, o modelo em rede da instituição e o gráfico ligado a planilha no OneDrive;
     * no objeto, só o endereço que faz o Office abrir uma página (mhtml:, ms-…: ou terminado em "!").
     */
    private const REMOTE_PARTS = [
        'attachedTemplate' => '~^(?:https?|ftp):~i',
        'frame' => '~^(?:https?|ftp):~i',
        'subDocument' => '~^(?:https?|ftp):~i',
        'oleObject' => '~^(?:mhtml|ms-[\w-]+):|^https?:.*!$~i',
    ];

    /** Limites de leitura, em bytes. */
    private const MAX_READ = 25_000_000;
    private const MAX_PART = 5_000_000;
    private const MAX_PARTS_TOTAL = 40_000_000;

    /** Um docx comum tem dezenas de itens; contar milhões ocuparia o servidor. */
    private const MAX_ENTRIES = 5000;

    /** Tamanho do documento aberto; acima disso é bomba de descompactação. */
    private const MAX_UNPACKED = 200_000_000;

    /** Motivo da recusa (program, macro, archive, locked, active, remote) ou null. */
    public static function inspect(string $path, string $name): ?string
    {
        $head = (string) file_get_contents($path, false, null, 0, 1024);
        $reason = self::byName($name) ?? self::bySignature($head);
        if ($reason !== null) {
            return $reason;
        }
        if (str_starts_with($head, "PK\x03\x04")) {
            return self::zip($path);
        }
        // Leitores aceitam o cabeçalho do PDF em qualquer ponto do primeiro 1 KB.
        $isPdf = str_contains($head, '%PDF-');
        $isOle = str_starts_with($head, "\xD0\xCF\x11\xE0");
        $isRtf = str_starts_with($head, '{\\rt');
        if (!$isPdf && !$isOle && !$isRtf) {
            return null;
        }
        if (filesize($path) > self::MAX_READ) {
            throw new \LengthException('arquivo grande demais para inspecionar');
        }
        $data = (string) file_get_contents($path);
        return match (true) {
            $isPdf => self::pdf($data),
            $isOle => self::ole($data),
            default => preg_match('/\\\\objupdate\b/i', $data) ? 'active' : null,
        };
    }

    private static function byName(string $name): ?string
    {
        // O Windows ignora pontos e espaços no fim do nome.
        $name = rtrim($name, ". \t\r\n\0");
        return match (true) {
            self::endsIn($name, self::PROGRAMS) => 'program',
            self::endsIn($name, self::MACROS) => 'macro',
            self::endsIn($name, self::ARCHIVES) => 'archive',
            default => null,
        };
    }

    private static function endsIn(string $name, string $extensions): bool
    {
        return (bool) preg_match('/\.(?:' . $extensions . ')$/i', $name);
    }

    private static function bySignature(string $head): ?string
    {
        // "MZ" sozinho pode começar um texto; o programa traz também o aviso do DOS ou bytes nulos.
        if (str_starts_with($head, 'MZ') && str_contains($head, "\0")) {
            return 'program';
        }
        foreach (["\x7FELF", "\xCF\xFA\xED\xFE", "\xCE\xFA\xED\xFE", "\xCA\xFE\xBA\xBE", "L\0\0\0\x01\x14\x02\0", 'ITSF', '#!/', '<?php'] as $magic) {
            if (str_starts_with($head, $magic)) {
                return 'program';
            }
        }
        foreach (['Rar!', "7z\xBC\xAF", 'MSCF', "\x1F\x8B", 'BZh', "\xFD7zXZ"] as $magic) {
            if (str_starts_with($head, $magic)) {
                return 'archive';
            }
        }
        return null;
    }

    /** Office atual (docx, xlsx, pptx) e OpenDocument (odt), que são ZIP por dentro. Outro ZIP não entra. */
    private static function zip(string $path): ?string
    {
        $zip = new \ZipArchive();
        if ($zip->open($path, \ZipArchive::RDONLY) !== true) {
            throw new \UnexpectedValueException('zip ilegível');
        }
        $isDocument = $zip->locateName('[Content_Types].xml', \ZipArchive::FL_NOCASE) !== false
            || str_starts_with((string) $zip->getFromName('mimetype', 100), 'application/vnd.oasis.opendocument.');
        if (!$isDocument || $zip->numFiles > self::MAX_ENTRIES) {
            return 'archive';
        }
        $total = 0;
        $unpacked = 0;
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $stat = $zip->statIndex($i);
            $part = str_replace('\\', '/', (string) $stat['name']);
            $unpacked += $stat['size'];
            // Tamanho negativo: número forjado, grande demais para o PHP.
            if ($stat['size'] < 0 || $unpacked > self::MAX_UNPACKED) {
                return 'archive';
            }
            if ($stat['encryption_method'] !== \ZipArchive::EM_NONE) {
                return 'locked';
            }
            $reason = self::byName($part);
            if ($reason !== null) {
                return $reason;
            }
            if (preg_match('~(?:^|/)vbaProject\.bin$|(?:^|/)macrosheets/|^Basic/[^/]+/(?!script-l[bc]\.xml$)[^/]+\.xml$|^Scripts/.+[^/]$~i', $part)) {
                return 'macro';
            }
            if ($part === 'META-INF/manifest.xml'
                && str_contains((string) $zip->getFromIndex($i, self::MAX_PART), 'encryption-data')) {
                return 'locked';
            }
            $isRels = str_ends_with(strtolower($part), '.rels');
            $isObject = (bool) preg_match('~/embeddings/[^/]+\.bin$~i', $part);
            // Passado o limite, segue conferindo só os nomes.
            if ((!$isRels && !$isObject) || $total > self::MAX_PARTS_TOTAL) {
                continue;
            }
            $content = (string) $zip->getFromIndex($i, self::MAX_PART);
            $total += strlen($content);
            $reason = $isRels ? self::rels($content) : self::ole($content);
            if ($reason !== null) {
                return $reason;
            }
        }
        return null;
    }

    /** Modelo, objeto ou documento que o Office baixaria da internet ao abrir. */
    private static function rels(string $xml): ?string
    {
        if ($xml === '') {
            return null;
        }
        $previous = libxml_use_internal_errors(true);
        $reader = \XMLReader::XML($xml, null, LIBXML_NONET);
        $reason = null;
        while ($reason === null && $reader && $reader->read()) {
            $pattern = self::REMOTE_PARTS[basename((string) $reader->getAttribute('Type'))] ?? null;
            if ($pattern !== null
                && $reader->getAttribute('TargetMode') === 'External'
                && preg_match($pattern, trim((string) $reader->getAttribute('Target')))) {
                $reason = 'remote';
            }
        }
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        return $reason;
    }

    /** Office antigo (doc, xls, ppt), instalador MSI e objetos embutidos. */
    private static function ole(string $data): ?string
    {
        $utf16 = fn (string $text) => implode("\0", str_split($text)) . "\0";
        return match (true) {
            str_contains($data, "\x84\x10\x0C\0\0\0\0\0\xC0\0\0\0\0\0\0\x46") => 'program',
            str_contains($data, $utf16('_VBA_PROJECT')) => 'macro',
            str_contains($data, $utf16('EncryptedPackage')) => 'locked',
            str_contains($data, $utf16('Ole10Native'))
                // Nome e caminho do arquivo embutido vêm logo após a marca 02 00.
                && preg_match('/\x02\0(?:[^\0]{1,260}\0)?[^\0-\x1F@]{1,260}\.(?:' . self::PROGRAMS . '|' . self::MACROS . ')\0/i', $data) === 1 => 'program',
            default => null,
        };
    }

    /** PDF com JavaScript ou com ordem de abrir programa, inclusive em objetos comprimidos. */
    private static function pdf(string $data): ?string
    {
        // A ação é sempre /S /JavaScript ou /S /Launch; a palavra solta pode ser só texto do artigo.
        $active = '~' . self::pdfName('S') . '(?:\s|%[^\r\n]*[\r\n])*+(?:' . self::pdfName('JavaScript') . '|' . self::pdfName('Launch') . ')~';
        if (preg_match($active, $data)) {
            return 'active';
        }
        $read = 0;
        $total = 0;
        $offset = 0;
        while (preg_match('~' . self::pdfName('ObjStm') . '~', $data, $match, PREG_OFFSET_CAPTURE, $offset)) {
            $start = strpos($data, 'stream', $match[0][1] + 7);
            if ($start === false) {
                break;
            }
            $offset = $start;
            $start += 6 + strspn($data, " \t\r\n", $start + 6, 4);
            $end = strpos($data, 'endstream', $start) ?: strlen($data);
            $objects = @zlib_decode(substr($data, $start, min($end - $start, self::MAX_PART)), self::MAX_PART);
            $read += $end - $start;
            $total += strlen((string) $objects);
            // Num PDF normal cada trecho é lido uma vez; passar disso é estrutura forjada.
            if ($read > 2 * strlen($data) || ($objects && preg_match($active, $objects))) {
                return 'active';
            }
            if ($total > self::MAX_PARTS_TOTAL) {
                throw new \LengthException('pdf grande demais para inspecionar');
            }
        }
        return null;
    }

    /** Nome de PDF em que qualquer letra pode vir como #hh (/J#61vaScript). */
    private static function pdfName(string $name): string
    {
        $letters = array_map(fn ($c) => '(?:' . $c . '|\#(?i:' . bin2hex($c) . '))', str_split($name));
        return '/' . implode('', $letters) . '(?![A-Za-z0-9_\#])';
    }
}
