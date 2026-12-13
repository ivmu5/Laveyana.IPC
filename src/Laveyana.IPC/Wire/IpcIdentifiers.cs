namespace Laveyana.IPC.Wire;

internal static class IpcIdentifiers
{
    internal static bool IsCanonical(string? value, int maximumLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maximumLength)
            return false;
        bool start = true;
        foreach (char c in value)
        {
            if (c == '.')
            {
                if (start) return false;
                start = true;
            }
            else if (c is >= 'a' and <= 'z' or >= '0' and <= '9')
                start = false;
            else
                return false;
        }
        return !start;
    }
}
