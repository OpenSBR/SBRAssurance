using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using SBRAssurance;
using SBRAssurance.Model;

namespace OpenSBR.Xades.Tests.Infrastructure;

/// <summary>
/// A document to sign, with the transform set and commitment type the user would pick in the app.
/// </summary>
internal sealed class DocumentToSign
{
    public DocumentToSign(string fileName, TransformSet transformSet, string commitmentTypeId)
    {
        FileName = fileName;
        TransformSet = transformSet;
        CommitmentTypeId = commitmentTypeId;
    }

    public string FileName { get; }

    public TransformSet TransformSet { get; }

    public string CommitmentTypeId { get; }
}

/// <summary>
/// Creates signatures the way MainWindow.Sign_Click does, with fixed inputs (signing time, local policy file)
/// so that the output is deterministic and can be compared byte for byte.
/// </summary>
internal static class BaselineSigner
{
    /// <summary>Fixed signing time, Unspecified so that it is written as is (no timezone, as this version writes it) and the output doesn't depend on the machine's timezone.</summary>
    public static readonly DateTime SigningTime = new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Unspecified);

    public static byte[] Sign(X509Certificate2 certificate, SignPolicy policy, IReadOnlyList<DocumentToSign> documents)
    {
        List<XadesFile> files = new List<XadesFile>();
        foreach (DocumentToSign document in documents)
        {
            XadesFile xadesFile = new XadesFile(document.FileName, document.TransformSet.TransformChain, SignedXml.XmlDsigSHA256Url);
            xadesFile.CommitmentTypeId = document.CommitmentTypeId;
            files.Add(xadesFile);
        }

        return Sign(certificate, policy, files, ResolveDocument);
    }

    /// <summary>Signs prepared XadesFile objects with the fixed policy settings and signing time.</summary>
    public static byte[] Sign(X509Certificate2 certificate, SignPolicy policy, IEnumerable<XadesFile> files, XadesSignature.UriResolver resolver)
    {
        XadesSignature xadesSignature = CreateConfiguredSignature(policy);
        xadesSignature.Files.AddRange(files);

        using (Stream signatureStream = xadesSignature.CreateSignature(certificate, resolver))
        using (MemoryStream buffer = new MemoryStream())
        {
            signatureStream.CopyTo(buffer);
            return buffer.ToArray();
        }
    }

    /// <summary>A new XadesSignature with policy, signing time and methods set as in MainWindow.Sign_Click.</summary>
    public static XadesSignature CreateConfiguredSignature(SignPolicy policy)
    {
        XadesSignature xadesSignature = new XadesSignature();

        xadesSignature.SignatureProperties.PolicyId = policy.Id;
        xadesSignature.SignatureProperties.PolicyTransformChain = policy.TransformChain;
        xadesSignature.SignatureProperties.PolicyDigestMethod = policy.PolicyDigest;
        xadesSignature.SignatureProperties.PolicyDigest = policy.Digest;
        xadesSignature.SignatureProperties.SigningTime = SigningTime;

        xadesSignature.CanonicalizationMethod = SignedXml.XmlDsigC14NWithCommentsTransformUrl;
        xadesSignature.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        return xadesSignature;
    }

    /// <summary>Resolver like MainWindow.ResolveUri: file name to stream. Streams are not disposed by the library (B08e).</summary>
    public static Stream ResolveDocument(string fileName)
    {
        return File.OpenRead(TestPaths.Document(fileName));
    }

    public static TransformSet TransformSetByName(Settings settings, string name)
    {
        return settings.TransformSets.Single(x => x.Name == name);
    }
}
