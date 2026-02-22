using System.Text.RegularExpressions;

namespace SafeValue.Security;

public static class InputSanitizer
{
    private static readonly Regex ScriptTagRegex = new("<script.*?>.*?</script>", RegexOptions.IgnoreCase | RegexOptions.Singleline, TimeSpan.FromMilliseconds(250));

    private static readonly Regex SqlPatternRegex = new("(--|;|/\\*|\\*/|\\bxp_\\w+\\b|\\bunion\\b|\\bselect\\b|\\binsert\\b|\\bupdate\\b|\\bdelete\\b|\\bdrop\\b|\\bexec\\b)", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(250));

    private static readonly Regex DangerousCharsRegex = new("[<>\"'`]", RegexOptions.None, TimeSpan.FromMilliseconds(250));

    private static readonly Regex ControlCharsRegex = new("[\\u0000-\\u001F\\u007F]", RegexOptions.None, TimeSpan.FromMilliseconds(250));

    public static string Sanitize(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        var value = input.Trim();
        value = ScriptTagRegex.Replace(value, string.Empty);
        value = SqlPatternRegex.Replace(value, string.Empty);
        value = DangerousCharsRegex.Replace(value, string.Empty);
        value = ControlCharsRegex.Replace(value, string.Empty);

        return value.Trim();
    }

    public static bool WasModified(string original, string sanitized)
    {
        return !string.Equals(original?.Trim(), sanitized, StringComparison.Ordinal);
    }
}
