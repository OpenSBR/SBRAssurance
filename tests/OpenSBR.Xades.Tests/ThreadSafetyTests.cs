using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using OpenSBR.Xades.Tests.Infrastructure;
using SBRAssurance;
using SBRAssurance.Model;
using Xunit;

namespace OpenSBR.Xades.Tests;

/// <summary>
/// B09: Transform and TransformChain objects keep state between LoadInput and GetOutput. The app parses its transform
/// sets and policies once and reuses them; with concurrent signing (e.g. in a server) that gives wrong digests
/// without any error. Correct behaviour: signing in parallel with shared settings gives the same result as sequentially.
/// </summary>
public class ThreadSafetyTests
{
    private const int ThreadCount = 16;

    [Fact]
    public void Sign_SharedTransformSetInParallel_GivesSameDigestsAsSequential()
    {
        Settings settings = Baseline.LoadSettings();
        SignPolicy policy = Baseline.LoadPolicyV2();
        TransformSet sharedTransformSet = BaselineSigner.TransformSetByName(settings, Baseline.TransformSetFilterSubtract);
        List<DocumentToSign> documents = new List<DocumentToSign>
        {
            new DocumentToSign("instance.xbrl", sharedTransformSet, Baseline.CommitmentExpressOpinion),
            new DocumentToSign("plain.xml", sharedTransformSet, Baseline.CommitmentIntegrityOfObject),
        };

        using (X509Certificate2 certificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA))
        {
            string expected = SignatureSummary.Create(BaselineSigner.Sign(certificate, policy, documents));

            string[] results = new string[ThreadCount];
            Exception?[] errors = new Exception?[ThreadCount];
            using (Barrier start = new Barrier(ThreadCount))
            {
                Thread[] threads = Enumerable.Range(0, ThreadCount).Select(index => new Thread(() =>
                {
                    // Own certificate per thread: only the transform set and policy objects are shared
                    using X509Certificate2 ownCertificate = TestCertificates.LoadWithPrivateKey(TestCertificates.SignerA);
                    start.SignalAndWait();
                    try
                    {
                        results[index] = SignatureSummary.Create(BaselineSigner.Sign(ownCertificate, policy, documents));
                    }
                    catch (Exception exception) when (exception is not OutOfMemoryException)
                    {
                        errors[index] = exception;
                    }
                })).ToArray();

                foreach (Thread thread in threads)
                    thread.Start();
                foreach (Thread thread in threads)
                    thread.Join();
            }

            Assert.All(errors, x => Assert.Null(x));
            Assert.All(results, x => Assert.Equal(expected, x));
        }
    }
}
