/**
 * Author: Ming Creekmore
 * Date: 12/1/2023
 * Filename: KeyClasses.cs
 *
 * Purpose: Classes used in the main Message program to reresent JSON: PrivateKey, IndividualKey, and Message
 */

namespace SecretMessages;

/// <summary>
/// Class to represent the private.key JSON file
/// </summary>
class PrivateKey
{
    /// <summary>
    /// Constructor for PrivateKey
    /// </summary>
    /// <param name="e">A list of strings, where each string is an email</param>
    /// <param name="k">A string representing the private key encoded in base64</param>
    public PrivateKey(List<string> e, string k)
    {
        emails = e;
        key = k;
    }
    public List<string> emails { get; set; }
    public string key { get; set; }
}

/// <summary>
/// Class to represent the public.key JSON file
/// </summary>
class IndividualKey
{
    /// <summary>
    /// Constructor for Individual
    /// </summary>
    /// <param name="e">A string representing an email</param>
    /// <param name="k">A string representing the public key encoded in base64</param>
    public IndividualKey(string e, string k)
    {
        email = e;
        key = k;
    }
    public string email { get; set; }
    public string key { get; set; }
}

/// <summary>
/// Class to represent the JSON message files given from the server
/// </summary>
class Message
{
    /// <summary>
    /// Constructor for PrivateKey
    /// </summary>
    /// <param name="email">A string representing an email</param>
    /// <param name="content">A string representing the message encrypted through RSA and encoded in base64</param>
    public string email { get; set; }
    public string content { get; set; }
    public Message(string e, string m)
    {
        email = e;
        content = m;
    }
        
}