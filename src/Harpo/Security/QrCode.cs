using System.Text;

namespace Harpo.Security;

/// <summary>
/// Draws a QR code (ISO/IEC 18004) for the one thing Harpo needs one for: handing
/// a one-time code key to an authenticator app. Text as bytes, error correction
/// level M, versions 1 to 10 (up to 213 bytes). Written here because the usual
/// library brings in a Windows drawing package.
/// </summary>
public static class QrCode
{
    // Per version, for level M: error correction bytes per block, then the data bytes of each block.
    private static readonly (int Ecc, int[] Blocks)[] Versions =
    [
        (10, [16]), (16, [28]), (26, [44]), (18, [32, 32]), (24, [43, 43]), (16, [27, 27, 27, 27]), (18, [31, 31, 31, 31]),
        (22, [38, 38, 39, 39]), (22, [36, 36, 36, 37, 37]), (26, [43, 43, 43, 43, 44]),
    ];

    // Where alignment patterns are centred, in both directions.
    private static readonly int[][] Alignment =
        [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];

    /// <summary>The modules, [row, column], true for dark, without the light border around it. Null if the text is too long.</summary>
    public static bool[,]? Encode(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        for (var version = 1; version <= Versions.Length; version++)
        {
            var lengthBits = version < 10 ? 8 : 16;
            if (4 + lengthBits + bytes.Length * 8 <= Versions[version - 1].Blocks.Sum() * 8)
            {
                return Draw(version, Interleave(version, DataBytes(version, lengthBits, bytes)));
            }
        }
        return null;
    }

    /// <summary>The dark modules as an SVG path in units of one module, including the border of four that scanners need.</summary>
    public static string ToSvgPath(bool[,] modules)
    {
        var path = new StringBuilder();
        for (var row = 0; row < modules.GetLength(0); row++)
        {
            for (var column = 0; column < modules.GetLength(1); column++)
            {
                if (modules[row, column])
                {
                    path.Append($"M{column + 4} {row + 4}h1v1h-1z");
                }
            }
        }
        return path.ToString();
    }

    private static byte[] DataBytes(int version, int lengthBits, byte[] content)
    {
        var bits = new List<bool>();
        void Add(int value, int count)
        {
            for (var i = count - 1; i >= 0; i--)
            {
                bits.Add((value >> i & 1) == 1);
            }
        }
        Add(0b0100, 4); // bytes
        Add(content.Length, lengthBits);
        foreach (var b in content)
        {
            Add(b, 8);
        }
        var capacity = Versions[version - 1].Blocks.Sum() * 8;
        Add(0, Math.Min(4, capacity - bits.Count));
        Add(0, (8 - bits.Count % 8) % 8);
        for (var pad = 0xEC; bits.Count < capacity; pad ^= 0xEC ^ 0x11)
        {
            Add(pad, 8);
        }
        return Enumerable.Range(0, capacity / 8)
            .Select(i => (byte)Enumerable.Range(0, 8).Sum(j => bits[i * 8 + j] ? 0x80 >> j : 0)).ToArray();
    }

    /// <summary>Splits the data into blocks, adds each block's error correction, and deals them out in turn.</summary>
    private static byte[] Interleave(int version, byte[] data)
    {
        var (eccLength, sizes) = Versions[version - 1];
        var blocks = new List<byte[]>();
        var start = 0;
        foreach (var size in sizes)
        {
            blocks.Add(data[start..(start + size)]);
            start += size;
        }
        var ecc = blocks.Select(b => ErrorCorrection(b, eccLength)).ToList();
        var result = new List<byte>();
        for (var i = 0; i < sizes.Max(); i++)
        {
            result.AddRange(blocks.Where(b => i < b.Length).Select(b => b[i]));
        }
        for (var i = 0; i < eccLength; i++)
        {
            result.AddRange(ecc.Select(e => e[i]));
        }
        return [.. result];
    }

    /// <summary>Reed-Solomon: the remainder of dividing the data by (x-1)(x-2)(x-4)… over GF(256).</summary>
    private static byte[] ErrorCorrection(byte[] data, int length)
    {
        var generator = new byte[length];
        generator[^1] = 1;
        byte root = 1;
        for (var i = 0; i < length; i++)
        {
            for (var j = 0; j < length; j++)
            {
                generator[j] = Multiply(generator[j], root);
                if (j + 1 < length)
                {
                    generator[j] ^= generator[j + 1];
                }
            }
            root = Multiply(root, 2);
        }
        var remainder = new byte[length];
        foreach (var b in data)
        {
            var factor = (byte)(b ^ remainder[0]);
            Array.Copy(remainder, 1, remainder, 0, length - 1);
            remainder[^1] = 0;
            for (var i = 0; i < length; i++)
            {
                remainder[i] ^= Multiply(generator[i], factor);
            }
        }
        return remainder;
    }

    private static byte Multiply(byte x, byte y)
    {
        var product = 0;
        for (var i = 7; i >= 0; i--)
        {
            product = product << 1 ^ (product >> 7) * 0x11D;
            product ^= (y >> i & 1) * x;
        }
        return (byte)product;
    }

    private static bool[,] Draw(int version, byte[] codewords)
    {
        var size = version * 4 + 17;
        var modules = new bool[size, size];
        var fixedOnes = new bool[size, size]; // everything that is not data
        void Set(int row, int column, bool dark)
        {
            modules[row, column] = dark;
            fixedOnes[row, column] = true;
        }

        for (var i = 0; i < size; i++) // timing
        {
            Set(6, i, i % 2 == 0);
            Set(i, 6, i % 2 == 0);
        }
        foreach (var (row, column) in new[] { (3, 3), (3, size - 4), (size - 4, 3) }) // finders and the light line around them
        {
            for (var dy = -4; dy <= 4; dy++)
            {
                for (var dx = -4; dx <= 4; dx++)
                {
                    if (row + dy >= 0 && row + dy < size && column + dx >= 0 && column + dx < size)
                    {
                        Set(row + dy, column + dx, Math.Max(Math.Abs(dy), Math.Abs(dx)) is not (2 or 4));
                    }
                }
            }
        }
        var centres = Alignment[version - 1];
        foreach (var row in centres)
        {
            foreach (var column in centres)
            {
                if ((row, column) == (6, 6) || (row, column) == (6, size - 7) || (row, column) == (size - 7, 6))
                {
                    continue; // a finder is there
                }
                for (var dy = -2; dy <= 2; dy++)
                {
                    for (var dx = -2; dx <= 2; dx++)
                    {
                        Set(row + dy, column + dx, Math.Max(Math.Abs(dy), Math.Abs(dx)) != 1);
                    }
                }
            }
        }
        if (version >= 7)
        {
            var bits = version << 12 | Remainder(version, 12, 0x1F25);
            for (var i = 0; i < 18; i++)
            {
                Set(size - 11 + i % 3, i / 3, (bits >> i & 1) == 1);
                Set(i / 3, size - 11 + i % 3, (bits >> i & 1) == 1);
            }
        }
        DrawFormat(0); // reserves its place; the real one depends on the mask

        // Data: two columns at a time from the right, up and down in turn, past the timing column.
        var next = 0;
        for (var right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6)
            {
                right = 5;
            }
            for (var i = 0; i < size; i++)
            {
                var row = (right + 1 & 2) == 0 ? size - 1 - i : i;
                foreach (var column in new[] { right, right - 1 })
                {
                    if (!fixedOnes[row, column] && next < codewords.Length * 8)
                    {
                        modules[row, column] = (codewords[next >> 3] >> 7 - (next & 7) & 1) == 1;
                        next++;
                    }
                }
            }
        }

        var best = Enumerable.Range(0, 8).MinBy(mask =>
        {
            Apply(mask);
            DrawFormat(mask);
            var penalty = Penalty(modules);
            Apply(mask); // once more undoes it
            return penalty;
        });
        Apply(best);
        DrawFormat(best);
        return modules;

        void Apply(int mask)
        {
            for (var r = 0; r < size; r++)
            {
                for (var c = 0; c < size; c++)
                {
                    modules[r, c] ^= !fixedOnes[r, c] && mask switch
                    {
                        0 => (r + c) % 2 == 0,
                        1 => r % 2 == 0,
                        2 => c % 3 == 0,
                        3 => (r + c) % 3 == 0,
                        4 => (r / 2 + c / 3) % 2 == 0,
                        5 => r * c % 2 + r * c % 3 == 0,
                        6 => (r * c % 2 + r * c % 3) % 2 == 0,
                        _ => ((r + c) % 2 + r * c % 3) % 2 == 0,
                    };
                }
            }
        }

        void DrawFormat(int mask)
        {
            // Level M is 00, so the five data bits are just the mask.
            var bits = (mask << 10 | Remainder(mask, 10, 0x537)) ^ 0x5412;
            bool Bit(int i) => (bits >> i & 1) == 1;
            for (var i = 0; i < 15; i++)
            {
                // Around the top left finder, skipping the timing lines…
                var (row, column) = i switch
                {
                    < 6 => (i, 8),
                    6 => (7, 8),
                    7 => (8, 8),
                    8 => (8, 7),
                    _ => (8, 14 - i),
                };
                Set(row, column, Bit(i));
                // …and again, split between the other two.
                (row, column) = i < 8 ? (8, size - 1 - i) : (size - 15 + i, 8);
                Set(row, column, Bit(i));
            }
            Set(size - 8, 8, true);
        }
    }

    /// <summary>The check bits of format and version information.</summary>
    private static int Remainder(int value, int length, int generator)
    {
        var remainder = value;
        for (var i = 0; i < length; i++)
        {
            remainder = remainder << 1 ^ (remainder >> length - 1) * generator;
        }
        return remainder;
    }

    /// <summary>How hard the pattern is to scan, by the standard's four rules.</summary>
    private static int Penalty(bool[,] modules)
    {
        var size = modules.GetLength(0);
        var penalty = 0;
        var dark = 0;
        for (var a = 0; a < size; a++)
        {
            foreach (var across in new[] { true, false })
            {
                bool At(int b) => across ? modules[a, b] : modules[b, a];
                var run = 1;
                for (var b = 1; b <= size; b++)
                {
                    if (b < size && At(b) == At(b - 1))
                    {
                        run++;
                        continue;
                    }
                    penalty += run >= 5 ? run - 2 : 0;
                    run = 1;
                }
                for (var b = 0; b + 11 <= size; b++) // looks like a finder
                {
                    var pattern = 0;
                    for (var i = 0; i < 11; i++)
                    {
                        pattern = pattern << 1 | (At(b + i) ? 1 : 0);
                    }
                    penalty += pattern is 0b10111010000 or 0b00001011101 ? 40 : 0;
                }
            }
            for (var b = 0; b < size; b++)
            {
                dark += modules[a, b] ? 1 : 0;
                if (a > 0 && b > 0 && modules[a, b] == modules[a - 1, b] && modules[a, b] == modules[a, b - 1] && modules[a, b] == modules[a - 1, b - 1])
                {
                    penalty += 3;
                }
            }
        }
        return penalty + Math.Abs(dark * 20 - size * size * 10) / (size * size) * 10;
    }
}
