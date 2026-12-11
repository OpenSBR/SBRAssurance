using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace OpenSBR.Xades.Tests.Infrastructure;

/// <summary>
/// Documents held in memory, with a resolver for XadesSignature. Lets a test change a document's content
/// between signing and verifying without touching the committed test data.
/// </summary>
internal sealed class InMemoryDocuments
{
    private readonly Dictionary<string, byte[]> _documents = new Dictionary<string, byte[]>(StringComparer.Ordinal);

    public static InMemoryDocuments FromTestData(params string[] fileNames)
    {
        InMemoryDocuments documents = new InMemoryDocuments();
        foreach (string fileName in fileNames)
            documents.Set(fileName, File.ReadAllBytes(TestPaths.Document(fileName)));
        return documents;
    }

    public InMemoryDocuments Set(string name, byte[] content)
    {
        _documents[name] = content;
        return this;
    }

    public InMemoryDocuments Remove(string name)
    {
        _documents.Remove(name);
        return this;
    }

    /// <summary>Replaces text in a document (UTF-8); fails if the text isn't found, so a typo can't make a test pass.</summary>
    public InMemoryDocuments Replace(string name, string oldText, string newText)
    {
        string content = Encoding.UTF8.GetString(_documents[name]);
        if (!content.Contains(oldText))
            throw new ArgumentException($"'{oldText}' not found in {name}.", nameof(oldText));
        _documents[name] = Encoding.UTF8.GetBytes(content.Replace(oldText, newText));
        return this;
    }

    /// <summary>Resolver for XadesSignature: returns null for unknown names, like MainWindow.ResolveUri.</summary>
    public Stream? Resolve(string name)
    {
        return _documents.TryGetValue(name, out byte[]? content) ? new MemoryStream(content, writable: false) : null;
    }
}
