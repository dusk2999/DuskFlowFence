using System.Runtime.InteropServices;

namespace DuskFlowFence.Network.Windows.Wfp.Native;

internal sealed unsafe class UnmanagedArena : IDisposable
{
    private readonly List<IntPtr> _allocations = [];
    private bool _disposed;

    internal IntPtr Allocate(int byteCount)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfLessThan(byteCount, 1);

        var pointer = Marshal.AllocHGlobal(byteCount);
        new Span<byte>(pointer.ToPointer(), byteCount).Clear();
        _allocations.Add(pointer);
        return pointer;
    }

    internal IntPtr AllocateBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return IntPtr.Zero;
        }

        var pointer = Allocate(bytes.Length);
        bytes.CopyTo(new Span<byte>(pointer.ToPointer(), bytes.Length));
        return pointer;
    }

    internal IntPtr AllocateString(string value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(value);

        var pointer = Marshal.StringToHGlobalUni(value);
        _allocations.Add(pointer);
        return pointer;
    }

    internal IntPtr AllocateStruct<T>(in T value)
        where T : unmanaged
    {
        var pointer = Allocate(sizeof(T));
        *(T*)pointer = value;
        return pointer;
    }

    internal IntPtr AllocateArray<T>(IReadOnlyList<T> values)
        where T : unmanaged
    {
        ArgumentNullException.ThrowIfNull(values);
        if (values.Count == 0)
        {
            return IntPtr.Zero;
        }

        var pointer = Allocate(checked(sizeof(T) * values.Count));
        var destination = new Span<T>(pointer.ToPointer(), values.Count);
        for (var index = 0; index < values.Count; index++)
        {
            destination[index] = values[index];
        }

        return pointer;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        for (var index = _allocations.Count - 1; index >= 0; index--)
        {
            Marshal.FreeHGlobal(_allocations[index]);
        }

        _allocations.Clear();
        _disposed = true;
    }
}
