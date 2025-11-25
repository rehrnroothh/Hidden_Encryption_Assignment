import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.MessageDigest;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;


public class Hiddec {
    public static void main(String[] args) throws Exception {
        if (args.length!= 3) {
            System.err.println("Invalid format, please give three arguments for key, inputfile, and outputfile, order does not matter");
            System.exit(1);
            return;
        }
        //pararmeters
        String keyString=null;
        String encryptedInput = null;
        String decryptedOutput = null;

        for (String argument:args){
            String[] splittedArg=argument.split("=",2);
            String argType= splittedArg[0];
            String argContent=splittedArg[1];

            if(argType.equals("--key")){
                keyString=argContent;
            }
            else if(argType.equals("--input")){
                encryptedInput=argContent;
            }else if(argType.equals("--output")){
                decryptedOutput=argContent;
            }else{
                System.err.println("Unknown argument, make sure to specify content with: --key=KEY, --input=inputfile, or --output=outputfile");
            }
        }
        if (keyString==null||encryptedInput==null||decryptedOutput==null) {
            System.err.println("One or more parameters missing");
            System.exit(1);
        }
        //key to bytes
        byte [] key= keyStringToBytes(keyString); 
        //input to bytes
        File inputFile= new File(encryptedInput);
        byte[] inputToBytes= new byte[(int) inputFile.length()];
        try(FileInputStream readInputStream= new FileInputStream(inputFile)){
            readInputStream.read(inputToBytes);
        }catch (Exception e) {
            System.err.println("could not read inputfile");
            System.exit(1);
        }
        //decrypted output
        byte[] decryptedData= decryptData(inputToBytes,key);

        //computation of hash
        MessageDigest md5= MessageDigest.getInstance("MD5");
        byte[] hashOfKey= md5.digest(key);

        //searcg
        int startofBlob= findBlobIndex(decryptedData, hashOfKey, 0);
        if (startofBlob== -1) {System.err.println("First H(k) not found"); System.exit(1); }
        
        int endOfBlob= findBlobIndex(decryptedData, hashOfKey, startofBlob+hashOfKey.length);
        if (endOfBlob == -1) {System.err.println("Second H(k) not found"); System.exit(1); }

        //extract secret info, hidden info
        int secretInfoStart = startofBlob+hashOfKey.length;
        int secretInfoEnd= endOfBlob;
        byte[] secretInfo= new byte[secretInfoEnd-secretInfoStart];
        for(int i=0;i<secretInfo.length;i++){
            secretInfo[i]=decryptedData[secretInfoStart+i];
        }
        //validate h' and h(data)
        int hPrimeStart= endOfBlob+hashOfKey.length;
        byte[] hPrime=new byte[16];
        for(int i=0;i<16;i++){
            hPrime[i]=decryptedData[hPrimeStart+i];
        }

        byte[] hData= md5.digest(secretInfo);
        boolean successfullOperation =java.util.Arrays.equals(hPrime,hData);
        if(!successfullOperation){ System.err.println("Verification failed, H(Data) does not equal H' ");
        System.exit(1);}

        try 
            (FileOutputStream output= new FileOutputStream(decryptedOutput)){
                output.write(secretInfo);
                System.out.println("Successful operation, decrypted message written to "+decryptedOutput);
        } catch (Exception e) {
           System.err.println("failed to write hidden info to output");
        }

    }
        private static byte[] keyStringToBytes(String keyString){
            byte[] keyByets= new byte[keyString.length()/2];

            int index=0;
            for(int i=0; i<keyString.length();i+=2){
                String bytePair=keyString.substring(i, i+2);
                keyByets[index]= (byte)Integer.parseInt(bytePair,16);
                index++;
            }
            return keyByets;
        }

        private static byte[] decryptData(byte[] inputData, byte[] key) throws Exception{
            SecretKeySpec AESkey= new SecretKeySpec(key, "AES");
            Cipher decrytionCipher= Cipher.getInstance("AES/ECB/NoPadding");
            decrytionCipher.init(Cipher.DECRYPT_MODE, AESkey);
            byte[] decryptedData= decrytionCipher.doFinal(inputData);
            return decryptedData;
        }

        private static int findBlobIndex(byte[] container, byte[] hash, int start ){
            int endOfSearch=container.length - hash.length;
            for(int index=start;index<=endOfSearch; index++){
                boolean found=true;
                for(int j=0;j<hash.length;j++){
                    if (container[index+j] != hash[j]){
                        found=false;

                    }
                    
                } if(found){
                    return index;
                }

            } return -1;
        }

    }

