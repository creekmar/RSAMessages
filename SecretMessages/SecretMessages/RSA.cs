/**
 * Author: Ming Creekmore
 * Date: 12/1/2023
 * Filename: PrimeGen.cs
 *
 * Purpose: Library code for generating prime numbers, with extension methods to test if numbers are prime
 *          and to find the modular inverse
 */

using System.Diagnostics;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace SecretMessages
{
    /// <summary>
    /// Class for everything involving using RSA for message encrypting and decrypting
    /// </summary>
    class RSA
    {
        // this is our personal E value
        private BigInteger myE = new BigInteger(71993);

        /// <summary>
        /// Given the number of bits, generates and returns a prime number, that has the given number of bits
        /// </summary>
        /// <param name="bits">the number of bits of the prime number to generate</param>
        /// <returns>BigInteger holding a very large prime number</returns>
        private BigInteger? GeneratePrimeNum(int bits)
        {
            // In order to cancel parallel for loop
            var found = false;
            CancellationTokenSource cts = new();
            ParallelOptions options = new()
            {
                CancellationToken = cts.Token
            };
            Task.Factory.StartNew(() =>
            {
                while (!found) {}
                cts.Cancel();
            });
            
            // Generate random numbers until you find a prime number
            BigInteger? prime_int = null;
            try
            {
                Parallel.For(0, Int64.MaxValue, options,
                    (index, state) =>
                    {
                        var bit_array = RandomNumberGenerator.GetBytes(bits/8);
                        var integer = new BigInteger(bit_array);
                        if (integer < 0)
                        {
                            integer *= -1;
                        }
                        if (integer.PassesInitialPrimeTests())
                        {
                            if (integer.IsProbablyPrime())
                            {
                                prime_int = integer;
                                found = true;
                            }
                        }
                    }
                );
            }
            
            // Catching the canceled parallel for loop
            catch (OperationCanceledException) {}
            finally
            {
                cts.Dispose();
            }

            return prime_int;
        }
        
        /// <summary>
        /// Generates a public and a private key for RSA in the form of a base64 encoded string
        /// where the key is the given number of bits long
        /// </summary>
        /// <param name="bits">number of bits</param>
        /// <returns>
        /// a string array with two elements in it, the first one is the private key, the second one is the
        /// public key
        /// </returns>
        public string[] genBase64Keys(int bits)
        {
            // splitting bit size of p and q based on about a 60% split
            var bitSizeOne = bits/2 + (int) (bits * .2);
            var bitSizeTwo = bits - bitSizeOne;
            
            // generating prime numbers p and q 
            var primegen = new RSA();
            BigInteger? p, q;
            do
            {
                p = primegen.GeneratePrimeNum(bitSizeOne);
            } while (p is null);
            do
            {
                q = primegen.GeneratePrimeNum(bitSizeTwo);
            } while (q is null);
            
            // calculation of N and d
            var N = (BigInteger) (p * q);
            var r = (BigInteger) ((p - 1) * (q - 1));
            var d = myE.modInverse(r);
            
            // transforming into the needed byte arrays for the key
            // note that the actual values are in little endian
            // and the length of the value strings are in big endian
            var byteD = d.ToByteArray(isBigEndian: false);
            var byteE = myE.ToByteArray(isBigEndian: false);
            var byteN = N.ToByteArray(isBigEndian: false);
            var byteDLength = BitConverter.GetBytes(byteD.Length);
            var byteELength = BitConverter.GetBytes(byteE.Length);
            var byteNLength = BitConverter.GetBytes(byteN.Length);
            
            if(BitConverter.IsLittleEndian)
            {
                Array.Reverse(byteDLength);
                Array.Reverse(byteELength);
                Array.Reverse(byteNLength);
            }
            var privateKey = byteDLength.Concat(byteD).Concat(byteNLength).Concat(byteN).ToArray();
            var publicKey = byteELength.Concat(byteE).Concat(byteNLength).Concat(byteN).ToArray();

            return new[] { Convert.ToBase64String(privateKey), Convert.ToBase64String(publicKey) };
        }

        /// <summary>
        /// gets the E/D and N values for RSA from the base64 encoded key string
        /// </summary>
        /// <param name="key">a base64 encoded key string</param>
        /// <returns>a BigInteger array with 2 values, the first is E/D, the second is N</returns>
        public BigInteger[] getE_NFromKey(string key)
        {
            var array = Convert.FromBase64String(key);
            BigInteger E, N;
            if (BitConverter.IsLittleEndian)
            {
                var e = BitConverter.ToInt32(array.Take(4).Reverse().ToArray());
                E = new BigInteger(array.Skip(4).Take(e).ToArray());
                var n = BitConverter.ToInt32(array.Skip(4 + e).Take(4).Reverse().ToArray());
                N = new BigInteger(array.Skip(e + 8).Take(n).ToArray());
            }
            else
            {
                var e = BitConverter.ToInt32(array.Take(4).ToArray());
                E = new BigInteger(array.Skip(4).Take(e).Reverse().ToArray());
                var n = BitConverter.ToInt32(array.Skip(4 + e).Take(4).ToArray());
                N = new BigInteger(array.Skip(e + 8).Take(n).Reverse().ToArray());
            }

            return new[] { E, N };
        }

        /// <summary>
        /// Encrypts a plaintext message using RSA
        /// </summary>
        /// <param name="E">the E value in RSA</param>
        /// <param name="N">the N value in RSA</param>
        /// <param name="message">plaintext message</param>
        /// <returns>the encrypted message in base64</returns>
        public string encryptMessage(BigInteger E, BigInteger N, string message)
        {
            var byteMsg = new BigInteger(Encoding.ASCII.GetBytes(message));
            var intMsg = BigInteger.ModPow(byteMsg, E, N);
            return Convert.ToBase64String(intMsg.ToByteArray());
        }

        /// <summary>
        /// Decrypts an encrypted message (that is base64 encoded) using RSA
        /// </summary>
        /// <param name="D">the D value in RSA</param>
        /// <param name="N">the N value in RSA</param>
        /// <param name="message">encrypted message in base64 encoding</param>
        /// <returns>the decrypted plaintext message</returns>
        public string decryptMessage(BigInteger D, BigInteger N, string message)
        {
            var encMsg = new BigInteger(Convert.FromBase64String(message));
            var decMsg = BigInteger.ModPow(encMsg, D, N).ToByteArray();
            return Encoding.ASCII.GetString(decMsg);
        }
        
    }

    /// <summary>
    /// A class to extend BigIntegers, with methods needed for RSA: if prime, and modInverse
    /// </summary>
    public static class Extensions
    {
        // All of the prime numbers to test in PassesInitialPrimeTests before doing IsProbablyPrime
        private static int[] int_array = new[] { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 
            71, 73, 79, 83, 89, 97, 101, 103, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 
            193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 
            317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 419, 421, 431, 433, 449, 457, 461, 463, 467, 479, 487, 
            491, 499, 503, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653,
            659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811, 
            821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929, 937, 941, 947, 953, 967,
            971, 977, 983, 991, 997, 1009, 1013, 1019, 1021, 1031, 1033, 1039, 1049, 1051, 1061, 1063, 1069, 1087, 1091, 
            1093, 1097, 1103, 1109, 1117, 1123, 1129, 1151, 1153, 1163, 1171, 1181, 1187, 1193, 1201, 1213, 1217, 1223,
            1229, 1231, 1237, 1249, 1259, 1277, 1279, 1283, 1289, 1291, 1297, 1301, 1303, 1307, 1319, 1321, 1327, 1361, 
            1367, 1373, 1381, 1399, 1409, 1423, 1427, 1429, 1433, 1439, 1447, 1451, 1453, 1459, 1471, 1481, 1483, 1487,
            1489, 1493, 1499, 1511, 1523, 1531, 1543, 1549, 1553, 1559, 1567, 1571, 1579, 1583, 1597, 1601, 1607, 1609,
            1613, 1619, 1621, 1627, 1637, 1657
        };
    
        /// <summary>
        /// First initial tests to determine whether an integer is prime. If the given value is divisible by any of the
        /// in the int_array, then the number is composite and doesn't need to go through IsProbablyPrime
        /// </summary>
        /// <param name="value">The BigInteger to test</param>
        /// <returns>True: If the value should further be tested for prime. False: If value is composite</returns>
        public static Boolean PassesInitialPrimeTests(this BigInteger value)
        {
            foreach (var i in int_array)
            {
                if (value % i == 0)
                {
                    return false;
                }
            }

            return true;
        }
        
        /// <summary>
        /// Tests if a BigInteger value is prime using miller rabin's algorithm, that specifies factorization
        /// </summary>
        /// <param name="value">the BigInteger value to test</param>
        /// <param name="k">
        /// the number of "Witnesses" or times to repeat the tests. The greater the number, the more
        /// accurate
        /// </param>
        /// <returns>True if probably prime. False if composite</returns>
        public static Boolean IsProbablyPrime(this BigInteger value, int k = 10)
        {
            // Find d and r
            var d = value - 1;
            while (d % 2 == 0)
            {
                d /= 2;
            }
            var r = BigInteger.Log2((value - 1) / d) + 1;

            var bytes = value.GetByteCount();
            // Witness loop
            for (int i = 0; i < k; i++)
            {
                // Randomizing a
                BigInteger a;
                do
                {
                    a = new BigInteger(RandomNumberGenerator.GetBytes(bytes));
                    
                } while (a < 2 || a > value - 2);
                
                var x = BigInteger.ModPow(a, d, value);
                if (x == 1 || x == value - 1)
                {
                    continue;
                }

                // r loop
                var b = false;
                for (int j = 0; j < r - 1; j++)
                {
                    x = BigInteger.ModPow(x, 2, value);
                    if (x == value - 1)
                    {
                        b = true;
                        break;
                    }
                }

                // To be able to continue witness loop from the inner r loop 
                if (b)
                {
                    continue;
                }
                return false;
            }
            
            return true;

        }

        /// <summary>
        /// Finds the modular inverse of BigIntegers
        /// Solving the expression d*a mod n = 1 for d.
        /// </summary>
        /// <param name="a">BigInteger that is the exponent</param>
        /// <param name="n">BigInteger that is the number to mod by </param>
        /// <returns>Integer d in the expression d*a mod n = 1</returns>
        public static BigInteger modInverse(this BigInteger a, BigInteger n)
        {
            BigInteger i = n, v = 0, d = 1;
            while (a > 0)
            {
                BigInteger t = i / a, x = a;
                a = i % x;
                i = x;
                x = d;
                d = v - t * x;
                v = x;
            }

            v %= n;
            if (v < 0) v = (v + n) % n;
            return v;
        }
    }
    
}