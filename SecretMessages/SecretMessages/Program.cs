/**
 * Author: Ming Creekmore
 * Date: 12/1/2023
 * Filename: Program.cs
 *
 * Purpose: Message program client that will connect to the server on the port 5000
 *          The server uses RSA to encrypt messages. The program assumes there is only one RSA public and private key
 *          for the local client stored in public.key and private.key. The program can have multiple indivual public
 *          keys for different emails on the server that will be saved as email.key. 
 */

using System.Numerics;
using Newtonsoft.Json;
using System.Text;

namespace SecretMessages
{
    class SecretMessages
    {
        private const string server = "http://someserver:5000";
        private const string privateFile = "private.key";
        private const string publicFile = "public.key";
        
        /// <summary>
        /// Based on the command line args, can generate a key, or send key or send message to server, or get key or
        /// message on the server kayrun.cs.rit.edu on the port 5000.
        /// keyGen <bits> will generate a new local private and public key in the current directory under files
        /// private.key and public.key
        /// sendKey <email> will send the local public key to the server under the given email
        /// getKey <email> will get the given email's public key on the server and save under the file email.key
        /// sendMsg <email> <plaintext> will send a message to the given email on the server,
        /// first encrypting the plaintext message using the public key in the email.key file
        /// getMsg <email> will get the latest message sent to the given email from the server
        /// </summary>
        /// <param name="args">command line args</param>
        static void Main(string[] args)
        {
            var keygen_usage = "dotnet run keyGen <bits>\n\t- bits - the number of bits of the generated key, " +
                               "this must be a positive integer.";
            var sendkey_usage = "dotnet run sendKey <email>\n\t- email - The email to use for the local generated " +
                                "keys on the network";
            var getkey_usage = "dotnet run getKey <email>\n\t- email - The email you want to get the public key.";
            var sendMsg_usage = "dotnet run sendMsg <email> <plaintext>\n\t- email - The email you want to send to " +
                                "using their public key on the local file\n\t- plaintext - The message you want to send";
            var getMsg_usage = "dotnet run getMsg <email>\n\t- email - the email you want to get messages for.";
            var usage_message = "dotnet run <option> <other arguments>\n\n" +
                                "Options\n\t" + keygen_usage + "\n\t" +
                                sendkey_usage + "\n\t" + getkey_usage + "\n\t" + sendMsg_usage + "\n\t" +
                                getMsg_usage;

            // Taking in the arguments and verifying them
            var client = new SecretMessages();
            var rsa = new RSA();
            if (args.Length > 1)
            {
                switch (args[0])
                {
                    //////////////////////
                    /// Key Generation ///
                    //////////////////////
                    case "keyGen":
                        if (args.Length != 2)
                        {
                            Console.WriteLine(keygen_usage);
                        }
                        else
                        {
                            try
                            {
                                var bits = int.Parse(args[1]);
                                if (bits <= 0)
                                {
                                    Console.WriteLine(keygen_usage);
                                }
                                else
                                {
                                    var keys = rsa.genBase64Keys(bits);
                                    var privateKey =
                                        JsonConvert.SerializeObject(new PrivateKey(new List<string>(), keys[0]));
                                    var publicKey = JsonConvert.SerializeObject(new IndividualKey("", keys[1]));
                                    client.writeJsontoFile(privateFile, privateKey);
                                    client.writeJsontoFile(publicFile, publicKey);
                                }
                            }
                            catch (FormatException)
                            {
                                Console.WriteLine(keygen_usage);
                            }
                            
                        }
                        break;
                    ////////////////
                    /// Send Key ///
                    ////////////////
                    case "sendKey":
                        if (args.Length != 2)
                        {
                            Console.WriteLine(sendkey_usage);
                        }
                        else
                        {
                            try
                            {
                                // Reading local public.key file
                                IndividualKey? pubKey;
                                using (var sr = new StreamReader(publicFile))
                                {
                                    pubKey = JsonConvert.DeserializeObject<IndividualKey>(sr.ReadToEnd());
                                }

                                if (pubKey is null)
                                {
                                    Console.WriteLine("Error occured while deserializing key");
                                }
                                else
                                {
                                    // send key to server
                                    pubKey.email = args[1];
                                    client.sendKey(args[1], JsonConvert.SerializeObject(pubKey)).Wait();
                                    
                                    // reading local private.key
                                    PrivateKey? privateKey;
                                    using (var sr = new StreamReader(privateFile))
                                    {
                                        privateKey = JsonConvert.DeserializeObject<PrivateKey>(sr.ReadToEnd());
                                    }

                                    if (privateKey is null)
                                    {
                                        Console.WriteLine("Error occured while deserializing key");
                                    }
                                    else
                                    {
                                        // updating emails in private.key
                                        privateKey.emails.Add(args[1]);
                                        client.writeJsontoFile(privateFile, JsonConvert.SerializeObject(privateKey));
                                    }
                                }

                            }
                            catch (FileNotFoundException)
                            {
                                Console.WriteLine("Key has not been generated yet");
                            }
                            catch (IOException)
                            {
                                Console.WriteLine("Error reading from file :(");
                            }
                            catch (JsonReaderException)
                            {
                                Console.WriteLine(privateFile + " or " + publicFile + " file is not formatted correctly");
                            }

                        }

                        break;
                    ///////////////
                    /// Get Key ///
                    ///////////////
                    case "getKey":
                        if (args.Length != 2)
                        {
                            Console.WriteLine(getkey_usage);
                        }
                        var email = args[1];
                        client.getKey(email).Wait();
                        break;
                    ////////////////////
                    /// Send Message ///
                    ////////////////////
                    case "sendMsg":
                        if (args.Length != 3)
                        {
                            Console.WriteLine(sendMsg_usage);
                        }
                        else
                        {
                            try
                            {
                                // reading email.key
                                var filename = args[1] + ".key";
                                IndividualKey? pubkey;
                                using (var sr = new StreamReader(filename))
                                {
                                    pubkey = JsonConvert.DeserializeObject<IndividualKey>(sr.ReadToEnd());
                                }
                                
                                if (pubkey is null)
                                {
                                    Console.WriteLine("Error occured while deserializing key");
                                }
                                else
                                {
                                    // getting keys, encrypting message and sending it
                                    var keynums = rsa.getE_NFromKey(pubkey.key);
                                    var encMsg = rsa.encryptMessage(keynums[0], keynums[1], args[2]);
                                    var msg = new Message(args[1], encMsg);
                                    var json = JsonConvert.SerializeObject(msg);
                                    client.sendMsg(args[1], json).Wait();
                                }
                            }
                            catch (FileNotFoundException)
                            {
                                Console.WriteLine("Key does not exist for " + args[1]);
                            }
                            catch (IOException)
                            {
                                Console.WriteLine("Error Reading from file " + args[1] + ".key");
                            }
                            catch (JsonReaderException)
                            {
                                Console.WriteLine("File " + args[1] + ".key not formatted correctly");
                            }

                        }

                        break;
                    ///////////////////
                    /// Get Message ///
                    ///////////////////
                    case "getMsg":
                        if (args.Length != 2)
                        {
                            Console.WriteLine(getMsg_usage);
                        }
                        else
                        {
                            try
                            {
                                // reading private.key
                                PrivateKey? privKey;
                                using (var sr = new StreamReader(privateFile))
                                {
                                    privKey = JsonConvert.DeserializeObject<PrivateKey>(sr.ReadToEnd());
                                }

                                if (privKey is null)
                                {
                                    Console.WriteLine("Error occured while deserializing key");
                                }
                                else
                                {
                                    // checking if the given email is in the list of emails we have the private key for
                                    if (!privKey.emails.Contains(args[1]))
                                    {
                                        Console.WriteLine("Message cannot be decoded");
                                    }
                                    else
                                    {
                                        // getting the message from the server
                                        var task = client.getMsg(args[1]).WaitAsync(new CancellationToken());
                                        var encMsg = JsonConvert.DeserializeObject<Message>(task.Result);
                                        if (encMsg is null)
                                        {
                                            Console.WriteLine("Error occured when deserializing message from server");
                                        }
                                        else if (encMsg.content is null)
                                        {
                                            Console.WriteLine("No messages received for " + args[1]);
                                        }
                                        else
                                        {
                                            // decoding the message
                                            var keynums = rsa.getE_NFromKey(privKey.key);
                                            var decMsg = rsa.decryptMessage(keynums[0], keynums[1], encMsg.content);
                                            Console.WriteLine(decMsg);
                                        }
                                        

                                    }
                                }
                            }
                            catch (FileNotFoundException)
                            {
                                Console.WriteLine("Key has not been generated yet");
                            }
                            catch (IOException)
                            {
                                Console.WriteLine("Error reading file " + privateFile);
                            }
                            catch (JsonReaderException)
                            {
                                Console.WriteLine("File " + privateFile + " is not formatted correctly");
                            }
                           
                        }

                        break;
                    default:
                        Console.WriteLine(usage_message);
                        break;
                }
            }
            else
            {
                Console.WriteLine(usage_message);
            }
        }

        private void writeJsontoFile(string filename, string json)
        {
            try
            {
                using (var outputFile = new StreamWriter(filename))
                {
                    outputFile.Write(json);
                    outputFile.Flush();
                }
            }
            catch (IOException)
            {
                Console.WriteLine("Error writing to file " + filename);
            }
        }
        
        private async Task getKey(string email)
        {
            try
            {
                var client = new HttpClient();
                using var response = await client.GetAsync(server + "/Key/" + email);
                response.EnsureSuccessStatusCode();
                var responseBody = await response.Content.ReadAsStringAsync();
                if (responseBody.Equals(""))
                {
                    Console.WriteLine("Email does not exist");
                }
                else
                {
                    writeJsontoFile(email + ".key", responseBody);
                }
            }
            catch (HttpRequestException)
            {
                Console.WriteLine("Network Connection Error :(");
            }
        }
        
        private async Task sendKey(string email, string content)
        {
            try
            {
                var cont = new StringContent(content, Encoding.UTF8, "application/json");
                var client = new HttpClient();
                var response = await client.PutAsync(server + "/Key/" + email, cont);
                response.EnsureSuccessStatusCode();
                Console.WriteLine("Key saved");
            }
            catch (HttpRequestException)
            {
                Console.WriteLine("Network Connection Error :( ");
            }
        }
        
        private async Task<string> getMsg(string email)
        {
            try
            {
                HttpClient client = new HttpClient();
                using HttpResponseMessage response = await client.GetAsync(server + "/Message/" + email);
                response.EnsureSuccessStatusCode();
                string responseBody = await response.Content.ReadAsStringAsync();
                return responseBody;
            }
            catch (HttpRequestException)
            {
                Console.WriteLine("Network Connection Error :(");
            }

            return "";
        }
        
        private async Task sendMsg(string email, string content)
        {
            try
            {
                var cont = new StringContent(content, Encoding.UTF8, "application/json");
                HttpClient client = new HttpClient();
                using HttpResponseMessage response = await client.PutAsync(server + "/Message/" + email, cont);
                response.EnsureSuccessStatusCode();
                Console.WriteLine("Message written");
            }
            catch (HttpRequestException)
            {
                Console.WriteLine("Network Connection Error :(");
            }
        }
    }
    
}
